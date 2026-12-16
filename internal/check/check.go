package check

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/littlecedar/acme-estate/internal/client"
)

// Severity levels for findings (lowest → highest).
const (
	SeverityInfo     = "info"
	SeverityLow      = "low"
	SeverityModerate = "moderate"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

var severityRank = map[string]int{
	SeverityInfo:     0,
	SeverityLow:      1,
	SeverityModerate: 2,
	SeverityHigh:     3,
	SeverityCritical: 4,
}

// ErrNoCredentials is returned when an authenticated check is enabled without a username and password.
var ErrNoCredentials = errors.New("ACME_ESTATE_USERNAME and ACME_ESTATE_PASSWORD are required for --expiring, --failed-jobs and --audit-failure-limit")

// API is the subset of the admin client the checks use.
type API interface {
	Health() error
	Ready() error
	Login(username, password, mfaCode string) error
	Logout() error
	ListAllExpiring(days int, hideSuperseded bool) ([]client.ExpiringCert, client.ExpiringPage, error)
	ListAllJobs(status string) ([]client.Job, error)
	ListAudit(outcome string, limit, offset int) (client.Page[client.AuditEntry], error)
}

// Credentials sign in to the admin API.
type Credentials struct {
	Username string
	Password string
	MFACode  string
}

// Finding is one estate issue.
type Finding struct {
	Severity string            `json:"severity"`
	Kind     string            `json:"kind"`
	Summary  string            `json:"summary"`
	Details  map[string]string `json:"details,omitempty"`
}

// Options controls which surfaces are probed.
type Options struct {
	ExpiringInDays    int
	HideSuperseded    bool
	CheckHealth       bool
	CheckReady        bool
	CheckExpiring     bool
	CheckFailedJobs   bool
	AuditFailureLimit int // if >0, report when the audit failure total exceeds this
	FailOn            string
}

// DefaultOptions returns the default estate check.
func DefaultOptions() Options {
	return Options{
		ExpiringInDays:  14,
		HideSuperseded:  true,
		CheckHealth:     true,
		CheckReady:      true,
		CheckExpiring:   true,
		CheckFailedJobs: true,
		FailOn:          SeverityLow,
	}
}

func (o Options) needsAuth() bool {
	return o.CheckExpiring || o.CheckFailedJobs || o.AuditFailureLimit > 0
}

// Report is the full check result.
type Report struct {
	Findings       []Finding `json:"findings"`
	FindingCount   int       `json:"findingCount"`
	Failed         bool      `json:"failed"`
	FailOn         string    `json:"failOn"`
	AuthSkipped    bool      `json:"authSkipped,omitempty"`
	ExpiringDays   int       `json:"expiringDays,omitempty"`
	ExpiringTotal  int64     `json:"expiringTotal,omitempty"`
	ExpiringHidden int64     `json:"expiringHidden,omitempty"`
}

// Runner runs the checks against an admin listener.
type Runner struct {
	Client      API
	Credentials Credentials
	// Log receives progress lines; nil discards them.
	Log io.Writer
}

// Run probes /health and /ready first, then signs in only if an authenticated
// check is enabled and the listener is up.
func (r *Runner) Run(opts Options) (Report, error) {
	if r == nil || r.Client == nil {
		return Report{}, fmt.Errorf("nil client")
	}
	failOn, err := normalizeFailOn(opts.FailOn)
	if err != nil {
		return Report{}, err
	}
	if opts.needsAuth() && (r.Credentials.Username == "" || r.Credentials.Password == "") {
		return Report{}, ErrNoCredentials
	}

	rep := Report{FailOn: failOn}
	var findings []Finding

	if opts.CheckHealth {
		if err := r.Client.Health(); err != nil {
			findings = append(findings, Finding{
				Severity: SeverityCritical,
				Kind:     "health",
				Summary:  "admin /health failed",
				Details:  map[string]string{"error": err.Error()},
			})
		}
	}
	if opts.CheckReady {
		if err := r.Client.Ready(); err != nil {
			findings = append(findings, Finding{
				Severity: SeverityCritical,
				Kind:     "ready",
				Summary:  "admin /ready failed (database may be unavailable)",
				Details:  map[string]string{"error": err.Error()},
			})
		}
	}

	if opts.needsAuth() {
		if len(findings) > 0 {
			// Listener is down or degraded; the API checks would only fail on login.
			rep.AuthSkipped = true
		} else {
			authFindings, err := r.runAuthenticated(opts, &rep)
			if err != nil {
				return Report{}, err
			}
			findings = append(findings, authFindings...)
		}
	}

	rep.Findings = findings
	rep.FindingCount = len(findings)
	rep.Failed = shouldFail(findings, failOn)
	return rep, nil
}

func (r *Runner) runAuthenticated(opts Options, rep *Report) ([]Finding, error) {
	r.logf("signing in as %s\n", r.Credentials.Username)
	if err := r.Client.Login(r.Credentials.Username, r.Credentials.Password, r.Credentials.MFACode); err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	defer func() {
		if err := r.Client.Logout(); err != nil {
			r.logf("logout: %v\n", err)
		}
	}()

	var findings []Finding

	if opts.CheckExpiring {
		items, meta, err := r.Client.ListAllExpiring(opts.ExpiringInDays, opts.HideSuperseded)
		if err != nil {
			return nil, fmt.Errorf("list expiring: %w", err)
		}
		rep.ExpiringDays = opts.ExpiringInDays
		rep.ExpiringTotal = meta.Total
		rep.ExpiringHidden = meta.Hidden
		for _, cert := range items {
			name := strings.Join(cert.Identifiers, ", ")
			if name == "" {
				name = cert.OrderID
			}
			findings = append(findings, Finding{
				Severity: severityForDays(cert.DaysRemaining),
				Kind:     "expiring",
				Summary:  fmt.Sprintf("certificate for %s expires in %d day(s)", name, cert.DaysRemaining),
				Details: map[string]string{
					"orderId":    cert.OrderID,
					"profile":    cert.Profile,
					"notAfter":   cert.NotAfter,
					"certSerial": cert.CertSerial,
				},
			})
		}
	}

	if opts.CheckFailedJobs {
		jobs, err := r.Client.ListAllJobs("failed")
		if err != nil {
			return nil, fmt.Errorf("list failed jobs: %w", err)
		}
		for _, job := range jobs {
			details := map[string]string{
				"jobId":  job.ID,
				"kind":   job.Kind,
				"status": job.Status,
			}
			if job.LastError != "" {
				details["lastError"] = job.LastError
			}
			findings = append(findings, Finding{
				Severity: SeverityHigh,
				Kind:     "job_failed",
				Summary:  fmt.Sprintf("background job %s (%s) is failed", job.ID, job.Kind),
				Details:  details,
			})
		}
	}

	if opts.AuditFailureLimit > 0 {
		page, err := r.Client.ListAudit("failure", 1, 0)
		if err != nil {
			return nil, fmt.Errorf("list audit failures: %w", err)
		}
		if page.Total > int64(opts.AuditFailureLimit) {
			findings = append(findings, Finding{
				Severity: SeverityModerate,
				Kind:     "audit_failures",
				Summary:  fmt.Sprintf("audit trail has %d failure event(s) (threshold %d)", page.Total, opts.AuditFailureLimit),
				Details: map[string]string{
					"total":     fmt.Sprintf("%d", page.Total),
					"threshold": fmt.Sprintf("%d", opts.AuditFailureLimit),
				},
			})
		}
	}

	return findings, nil
}

func (r *Runner) logf(format string, args ...any) {
	if r.Log != nil {
		fmt.Fprintf(r.Log, format, args...)
	}
}

func normalizeFailOn(v string) (string, error) {
	failOn := strings.ToLower(strings.TrimSpace(v))
	switch {
	case failOn == "":
		return SeverityLow, nil
	case failOn == "none":
		return failOn, nil
	}
	if _, ok := severityRank[failOn]; !ok {
		return "", fmt.Errorf("invalid --fail-on %q (use none|info|low|moderate|high|critical)", v)
	}
	return failOn, nil
}

func severityForDays(days int64) string {
	switch {
	case days <= 3:
		return SeverityCritical
	case days <= 7:
		return SeverityHigh
	case days <= 14:
		return SeverityModerate
	default:
		return SeverityLow
	}
}

func shouldFail(findings []Finding, failOn string) bool {
	if failOn == "none" {
		return false
	}
	threshold := severityRank[failOn]
	for _, f := range findings {
		if severityRank[f.Severity] >= threshold {
			return true
		}
	}
	return false
}

// FormatHuman prints one line per finding.
func FormatHuman(f Finding) string {
	return fmt.Sprintf("[%s] %s %s", strings.ToUpper(f.Severity), f.Kind, f.Summary)
}
