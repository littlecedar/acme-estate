package check

import (
	"errors"
	"testing"

	"github.com/littlecedar/acme-estate/internal/client"
)

func TestSeverityForDays(t *testing.T) {
	cases := []struct {
		days int64
		want string
	}{
		{0, SeverityCritical},
		{3, SeverityCritical},
		{7, SeverityHigh},
		{14, SeverityModerate},
		{30, SeverityLow},
	}
	for _, tc := range cases {
		if got := severityForDays(tc.days); got != tc.want {
			t.Fatalf("days=%d: got %s want %s", tc.days, got, tc.want)
		}
	}
}

func TestShouldFail(t *testing.T) {
	findings := []Finding{
		{Severity: SeverityLow, Kind: "expiring", Summary: "soon"},
		{Severity: SeverityHigh, Kind: "job_failed", Summary: "boom"},
	}
	if !shouldFail(findings, SeverityHigh) {
		t.Fatal("expected fail on high")
	}
	if shouldFail(findings, SeverityCritical) {
		t.Fatal("did not expect fail on critical")
	}
	if shouldFail(findings, "none") {
		t.Fatal("fail-on none should never fail")
	}
}

func TestFormatHuman(t *testing.T) {
	line := FormatHuman(Finding{Severity: SeverityHigh, Kind: "expiring", Summary: "cert a"})
	want := "[HIGH] expiring cert a"
	if line != want {
		t.Fatalf("got %q want %q", line, want)
	}
}

type fakeAPI struct {
	healthErr, readyErr, loginErr error
	expiring                      []client.ExpiringCert
	expiringMeta                  client.ExpiringPage
	jobs                          []client.Job
	auditTotal                    int64

	loggedIn, loggedOut bool
	calls               []string
}

func (f *fakeAPI) Health() error { f.calls = append(f.calls, "health"); return f.healthErr }
func (f *fakeAPI) Ready() error  { f.calls = append(f.calls, "ready"); return f.readyErr }
func (f *fakeAPI) Login(_, _, _ string) error {
	f.calls = append(f.calls, "login")
	if f.loginErr != nil {
		return f.loginErr
	}
	f.loggedIn = true
	return nil
}
func (f *fakeAPI) Logout() error { f.calls = append(f.calls, "logout"); f.loggedOut = true; return nil }
func (f *fakeAPI) ListAllExpiring(int, bool) ([]client.ExpiringCert, client.ExpiringPage, error) {
	return f.expiring, f.expiringMeta, nil
}
func (f *fakeAPI) ListAllJobs(string) ([]client.Job, error) { return f.jobs, nil }
func (f *fakeAPI) ListAudit(string, int, int) (client.Page[client.AuditEntry], error) {
	return client.Page[client.AuditEntry]{Total: f.auditTotal}, nil
}

var creds = Credentials{Username: "viewer", Password: "pw"}

func TestRunHealthyEstate(t *testing.T) {
	api := &fakeAPI{
		expiring: []client.ExpiringCert{
			{OrderID: "o1", Identifiers: []string{"a.example.com"}, DaysRemaining: 2},
			{OrderID: "o2", DaysRemaining: 10},
		},
		expiringMeta: client.ExpiringPage{Page: client.Page[client.ExpiringCert]{Total: 2}, Hidden: 1},
		jobs:         []client.Job{{ID: "j1", Kind: "renew", Status: "failed", LastError: "timeout"}},
		auditTotal:   9,
	}
	opts := DefaultOptions()
	opts.AuditFailureLimit = 5
	rep, err := (&Runner{Client: api, Credentials: creds}).Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.FindingCount != 4 || !rep.Failed || rep.AuthSkipped {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if rep.ExpiringTotal != 2 || rep.ExpiringHidden != 1 || rep.ExpiringDays != 14 {
		t.Fatalf("expiring meta: %+v", rep)
	}
	if rep.Findings[1].Summary != "certificate for o2 expires in 10 day(s)" {
		t.Fatalf("order ID fallback: %q", rep.Findings[1].Summary)
	}
	if !api.loggedIn || !api.loggedOut {
		t.Fatal("expected login and logout")
	}
}

func TestRunSkipsLoginWhenUnhealthy(t *testing.T) {
	api := &fakeAPI{healthErr: errors.New("connection refused")}
	rep, err := (&Runner{Client: api, Credentials: creds}).Run(DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.AuthSkipped || !rep.Failed || rep.FindingCount != 1 || rep.Findings[0].Kind != "health" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if api.loggedIn {
		t.Fatal("should not log in when /health fails")
	}
}

func TestRunHealthOnlyNeedsNoCredentials(t *testing.T) {
	opts := DefaultOptions()
	opts.CheckExpiring, opts.CheckFailedJobs = false, false
	api := &fakeAPI{}
	rep, err := (&Runner{Client: api}).Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Failed || api.loggedIn {
		t.Fatalf("unexpected: %+v loggedIn=%v", rep, api.loggedIn)
	}
}

func TestRunErrors(t *testing.T) {
	if _, err := (&Runner{Client: &fakeAPI{}}).Run(DefaultOptions()); !errors.Is(err, ErrNoCredentials) {
		t.Fatalf("want ErrNoCredentials, got %v", err)
	}
	opts := DefaultOptions()
	opts.FailOn = "urgent"
	if _, err := (&Runner{Client: &fakeAPI{}, Credentials: creds}).Run(opts); err == nil {
		t.Fatal("want invalid --fail-on error")
	}
	api := &fakeAPI{loginErr: errors.New("bad password")}
	if _, err := (&Runner{Client: api, Credentials: creds}).Run(DefaultOptions()); err == nil {
		t.Fatal("want login error")
	}
	if api.loggedOut {
		t.Fatal("should not log out after a failed login")
	}
}

func TestRunFailOnNone(t *testing.T) {
	opts := DefaultOptions()
	opts.FailOn = "NONE"
	api := &fakeAPI{readyErr: errors.New("503")}
	rep, err := (&Runner{Client: api, Credentials: creds}).Run(opts)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Failed || rep.FailOn != "none" {
		t.Fatalf("unexpected: %+v", rep)
	}
}
