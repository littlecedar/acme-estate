package client

// Page is the common list envelope returned by acme-proxy admin listings.
type Page[T any] struct {
	Items  []T   `json:"items"`
	Total  int64 `json:"total"`
	Limit  int64 `json:"limit"`
	Offset int64 `json:"offset"`
}

// ExpiringPage adds the two members GET /api/expiring carries beside the page.
type ExpiringPage struct {
	Page[ExpiringCert]
	Hidden int64 `json:"hidden"`
	Days   int64 `json:"days"`
}

// ExpiringCert is one row from GET /api/expiring.
type ExpiringCert struct {
	OrderID       string   `json:"orderId"`
	Profile       string   `json:"profile"`
	AccountID     string   `json:"accountId"`
	CertSerial    string   `json:"certSerial"`
	Identifiers   []string `json:"identifiers"`
	NotAfter      string   `json:"notAfter"`
	DaysRemaining int64    `json:"daysRemaining"`
	SupersededBy  *struct {
		OrderID    string `json:"orderId"`
		CertSerial string `json:"certSerial"`
		NotAfter   string `json:"notAfter"`
		Via        string `json:"via"`
	} `json:"supersededBy,omitempty"`
}

// Job is one background queue row from GET /api/jobs.
type Job struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Status      string `json:"status"`
	Attempts    int64  `json:"attempts"`
	MaxAttempts int64  `json:"maxAttempts"`
	LastError   string `json:"lastError,omitempty"`
	RunAt       string `json:"runAt"`
}

// AuditEntry is one trail row from GET /api/audit.
type AuditEntry struct {
	ID        string `json:"id"`
	Profile   string `json:"profile,omitempty"`
	Event     string `json:"event,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	CreatedAt string `json:"createdAt,omitempty"`
	Message   string `json:"message,omitempty"`
}

// SessionResponse is returned by POST /api/session and GET /api/session.
type SessionResponse struct {
	CSRFToken   string `json:"csrfToken"`
	ExpiresAt   string `json:"expiresAt"`
	MFARequired bool   `json:"mfaRequired"`
	Step        string `json:"step"`
	User        *struct {
		Username string `json:"username"`
		Role     string `json:"role"`
	} `json:"user"`
}

// APIError is the admin JSON error body.
type APIError struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}
