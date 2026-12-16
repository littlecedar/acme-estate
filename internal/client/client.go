package client

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client talks to an acme-proxy admin listener (/health, /ready, /api/…).
type Client struct {
	baseURL    string
	httpClient *http.Client
	csrfToken  string
}

// New builds a client. Pass insecureSkipVerify only for lab self-signed admin TLS.
func New(baseURL string, insecureSkipVerify bool) (*Client, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("base URL is empty")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if insecureSkipVerify {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // lab-only opt-in
	}
	return &Client{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout:   30 * time.Second,
			Jar:       jar,
			Transport: transport,
		},
	}, nil
}

// Login creates an admin session. If MFA is required and mfaCode is set, completes it.
func (c *Client) Login(username, password, mfaCode string) error {
	body := map[string]string{
		"username": username,
		"password": password,
	}
	var session SessionResponse
	if err := c.doJSON(http.MethodPost, "/api/session", body, &session); err != nil {
		return err
	}
	if session.MFARequired {
		if strings.TrimSpace(mfaCode) == "" {
			return fmt.Errorf("server requires MFA (step=%s); set ACME_ESTATE_MFA_CODE or use a non-MFA viewer account for unattended checks", session.Step)
		}
		if err := c.doJSON(http.MethodPost, "/api/session/mfa", map[string]string{"code": mfaCode}, &session); err != nil {
			return fmt.Errorf("MFA verify failed: %w", err)
		}
	}
	if session.CSRFToken == "" {
		// Some successful sign-ins still need a follow-up GET for csrfToken.
		return c.RefreshSession()
	}
	c.csrfToken = session.CSRFToken
	return nil
}

// RefreshSession loads GET /api/session and stores csrfToken.
func (c *Client) RefreshSession() error {
	var session SessionResponse
	if err := c.doJSON(http.MethodGet, "/api/session", nil, &session); err != nil {
		return err
	}
	c.csrfToken = session.CSRFToken
	return nil
}

// Logout ends the current session.
func (c *Client) Logout() error {
	return c.doJSON(http.MethodDelete, "/api/session", nil, nil)
}

// Health hits GET /health (unauthenticated).
func (c *Client) Health() error {
	return c.ping("/health")
}

// Ready hits GET /ready (unauthenticated; 503 if DB is down).
func (c *Client) Ready() error {
	return c.ping("/ready")
}

func (c *Client) ping(path string) error {
	resp, err := c.httpClient.Get(c.baseURL + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("%s returned %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// ListExpiring pages GET /api/expiring.
func (c *Client) ListExpiring(days int, hideSuperseded bool, limit, offset int) (ExpiringPage, error) {
	q := url.Values{}
	q.Set("days", strconv.Itoa(days))
	q.Set("limit", strconv.Itoa(limit))
	q.Set("offset", strconv.Itoa(offset))
	if hideSuperseded {
		q.Set("superseded", "hide")
	}
	var page ExpiringPage
	err := c.doJSON(http.MethodGet, "/api/expiring?"+q.Encode(), nil, &page)
	return page, err
}

// ListAllExpiring walks pages until every matching row is collected.
func (c *Client) ListAllExpiring(days int, hideSuperseded bool) ([]ExpiringCert, ExpiringPage, error) {
	const pageSize = 50
	var (
		all    []ExpiringCert
		meta   ExpiringPage
		offset int
	)
	for {
		page, err := c.ListExpiring(days, hideSuperseded, pageSize, offset)
		if err != nil {
			return nil, ExpiringPage{}, err
		}
		if offset == 0 {
			meta = page
		}
		all = append(all, page.Items...)
		offset += len(page.Items)
		if offset >= int(page.Total) || len(page.Items) == 0 {
			meta.Items = all
			return all, meta, nil
		}
	}
}

// ListJobs pages GET /api/jobs with optional filters.
func (c *Client) ListJobs(status, kind string, limit, offset int) (Page[Job], error) {
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	q.Set("offset", strconv.Itoa(offset))
	if status != "" {
		q.Set("status", status)
	}
	if kind != "" {
		q.Set("kind", kind)
	}
	var page Page[Job]
	err := c.doJSON(http.MethodGet, "/api/jobs?"+q.Encode(), nil, &page)
	return page, err
}

// ListAllJobs walks pages for a status filter.
func (c *Client) ListAllJobs(status string) ([]Job, error) {
	const pageSize = 50
	var (
		all    []Job
		offset int
	)
	for {
		page, err := c.ListJobs(status, "", pageSize, offset)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		offset += len(page.Items)
		if offset >= int(page.Total) || len(page.Items) == 0 {
			return all, nil
		}
	}
}

// ListAudit pages GET /api/audit.
func (c *Client) ListAudit(outcome string, limit, offset int) (Page[AuditEntry], error) {
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	q.Set("offset", strconv.Itoa(offset))
	if outcome != "" {
		q.Set("outcome", outcome)
	}
	var page Page[AuditEntry]
	err := c.doJSON(http.MethodGet, "/api/audit?"+q.Encode(), nil, &page)
	return page, err
}

func (c *Client) doJSON(method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.baseURL+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	// Unsafe methods carry the session's CSRF token once one is known.
	if method != http.MethodGet && method != http.MethodHead && c.csrfToken != "" {
		req.Header.Set("X-CSRF-Token", c.csrfToken)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var apiErr APIError
		if json.Unmarshal(raw, &apiErr) == nil && apiErr.Error != "" {
			return fmt.Errorf("%s %s: %s (%s)", method, path, apiErr.Error, apiErr.Message)
		}
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}
