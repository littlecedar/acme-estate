package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestLoginAndListExpiring(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			_ = json.NewEncoder(w).Encode(SessionResponse{
				CSRFToken: "csrf-test",
				User: &struct {
					Username string `json:"username"`
					Role     string `json:"role"`
				}{Username: "viewer", Role: "viewer"},
			})
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/api/expiring", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ExpiringPage{
			Page: Page[ExpiringCert]{
				Items: []ExpiringCert{{
					OrderID:       "ord-1",
					Profile:       "prod",
					Identifiers:   []string{"app.example.com"},
					NotAfter:      "2026-12-20T00:00:00Z",
					DaysRemaining: 14,
					CertSerial:    "abc",
				}},
				Total:  1,
				Limit:  50,
				Offset: 0,
			},
			Hidden: 0,
			Days:   14,
		})
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/ready", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli, err := New(srv.URL, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Login("viewer", "secret", ""); err != nil {
		t.Fatal(err)
	}
	if err := cli.Health(); err != nil {
		t.Fatal(err)
	}
	if err := cli.Ready(); err != nil {
		t.Fatal(err)
	}
	items, meta, err := cli.ListAllExpiring(14, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || meta.Total != 1 {
		t.Fatalf("unexpected expiring result: %#v meta=%#v", items, meta)
	}
	if items[0].Identifiers[0] != "app.example.com" {
		t.Fatalf("identifier: %v", items[0].Identifiers)
	}
}

func TestMFAAndCSRFOnLogout(t *testing.T) {
	var logoutToken string
	mux := http.NewServeMux()
	mux.HandleFunc("/api/session", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			_ = json.NewEncoder(w).Encode(SessionResponse{MFARequired: true, Step: "totp"})
		case http.MethodDelete:
			logoutToken = r.Header.Get("X-CSRF-Token")
			w.WriteHeader(http.StatusNoContent)
		}
	})
	mux.HandleFunc("/api/session/mfa", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["code"] != "123456" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid_code","message":"wrong code"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(SessionResponse{CSRFToken: "csrf-mfa"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cli, _ := New(srv.URL, false)
	if err := cli.Login("u", "p", ""); err == nil || !strings.Contains(err.Error(), "ACME_ESTATE_MFA_CODE") {
		t.Fatalf("want MFA required error, got %v", err)
	}
	if err := cli.Login("u", "p", "000000"); err == nil || !strings.Contains(err.Error(), "invalid_code") {
		t.Fatalf("want API error, got %v", err)
	}
	if err := cli.Login("u", "p", "123456"); err != nil {
		t.Fatal(err)
	}
	if err := cli.Logout(); err != nil {
		t.Fatal(err)
	}
	if logoutToken != "csrf-mfa" {
		t.Fatalf("logout CSRF token = %q", logoutToken)
	}
}

func TestListAllJobsPages(t *testing.T) {
	const total = 120
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		var items []Job
		for i := offset; i < total && i < offset+limit; i++ {
			items = append(items, Job{ID: strconv.Itoa(i), Status: r.URL.Query().Get("status")})
		}
		_ = json.NewEncoder(w).Encode(Page[Job]{Items: items, Total: total})
	}))
	defer srv.Close()

	cli, _ := New(srv.URL, false)
	jobs, err := cli.ListAllJobs("failed")
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != total || jobs[total-1].ID != "119" || jobs[0].Status != "failed" {
		t.Fatalf("got %d jobs, last=%+v", len(jobs), jobs[len(jobs)-1])
	}
}

func TestPingReportsStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "db down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	cli, _ := New(srv.URL, false)
	if err := cli.Ready(); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("want 503 error, got %v", err)
	}
}
