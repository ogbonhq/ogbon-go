package ogbon

// Verdict values.
const (
	Allow     = "allow"
	Challenge = "challenge"
	Block     = "block"
)

// Fallback reasons: why Check chose "challenge" without an answer from Ogbon.
const (
	FallbackMissingToken     = "missing_token"
	FallbackTimeout          = "timeout"
	FallbackNetworkError     = "network_error"
	FallbackServerError      = "server_error"
	FallbackInvalidSecretKey = "invalid_secret_key"
	FallbackInvalidRequest   = "invalid_request"
	FallbackRateLimited      = "rate_limited"
	FallbackBadResponse      = "bad_response"
)

// Signal is one thing Ogbon noticed, such as {"key": "headless", "level": "high"}.
type Signal struct {
	Key   string `json:"key"`
	Level string `json:"level"`
}

// Rule is the rule in your dashboard that decided the verdict.
type Rule struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Verdict is what Ogbon decided about a request.
type Verdict struct {
	// Verdict is "allow" (go ahead), "challenge" (ask for a one-time code or passkey first) or "block" (stop).
	Verdict     string   `json:"verdict"`
	SessionID   string   `json:"session_id,omitempty"`
	DeviceID    string   `json:"device_id,omitempty"`
	Who         string   `json:"who,omitempty"` // person, bot, ai_agent or verified_agent
	Action      string   `json:"action,omitempty"`
	Platform    string   `json:"platform,omitempty"`
	TrustTier   string   `json:"trust_tier,omitempty"`
	Rule        *Rule    `json:"rule"`
	Signals     []Signal `json:"signals"`
	EmailDomain any      `json:"email_domain,omitempty"`
	Challenge   *struct {
		Kind   string `json:"kind"`
		Prompt string `json:"prompt"`
	} `json:"challenge,omitempty"`
	// UVVerified is true when the person confirmed this action with a passkey or device biometric.
	UVVerified    bool   `json:"uv_verified,omitempty"`
	Provenance    string `json:"provenance,omitempty"`
	HardwareKeyID string `json:"hardware_key_id,omitempty"`
	IntentReceipt string `json:"intent_receipt,omitempty"`
	IntentChain   any    `json:"intent_chain,omitempty"`
	// QuotaExceeded is true when your plan's monthly sessions are used up. Ogbon then allows everything unchecked.
	QuotaExceeded bool `json:"quota_exceeded,omitempty"`
	// Fallback is set by Check when Ogbon couldn't be asked and the verdict is the safe default, "challenge".
	Fallback string `json:"fallback,omitempty"`
	// Raw is the answer as Ogbon sent it.
	Raw map[string]any `json:"-"`
}

// Allowed reports whether the verdict is "allow".
func (v *Verdict) Allowed() bool { return v != nil && v.Verdict == Allow }

// Blocked reports whether the verdict is "block".
func (v *Verdict) Blocked() bool { return v != nil && v.Verdict == Block }

// Challenged reports whether the verdict is "challenge".
func (v *Verdict) Challenged() bool { return v != nil && v.Verdict == Challenge }

// VerdictParams is what you send to Ogbon for a verdict.
type VerdictParams struct {
	// Token is the one-time token from the browser or app, sent in the X-Ogbon-Token header.
	Token string
	// Action is the action being protected, such as "signup". Leave it empty to use the token's action.
	Action string
	// Email is the email address on the request.
	Email string
	// IP is the end user's IP address, not your server's.
	IP string
	// Path is the request path, such as "/api/signup".
	Path string
	// UserAgent is the end user's user agent. Only needed without a token.
	UserAgent string
	// Params are the details being approved, checked against a passkey proof.
	Params any
	// CardHash is a fingerprint that is unique to one card, such as your payment provider's. Never the card number.
	CardHash string
	// Links says who the request is about, such as {"phone": "+234 801 000 0001"} or {"student_number": "ST-113"}. Up to
	// five, with names you choose. Ogbon uses them to link the devices behind one attack. Each value is scrambled with
	// your secret key before it is sent, so Ogbon can match values but never sees them.
	Links map[string]string
}

// CheckParams is VerdictParams for Check.
type CheckParams struct {
	VerdictParams
	// AllowMissingToken asks Ogbon even when there is no token. By default a missing token gives "challenge".
	AllowMissingToken bool
}

// Challenge outcome statuses.
const (
	OutcomePassed    = "passed"
	OutcomeFailed    = "failed"
	OutcomeAbandoned = "abandoned"
)

// OutcomeParams says how a challenge ended.
type OutcomeParams struct {
	Status    string // "passed", "failed" or "abandoned"
	Kind      string // "email_otp", "sms_otp", "passkey" or "pow"
	Outcome   string // a sentence for the dashboard; Ogbon writes one if empty
	Attempts  int
	ElapsedMs int
}

// OutcomeResult is Ogbon's answer to ReportOutcome.
type OutcomeResult struct {
	OK        bool   `json:"ok"`
	SessionID string `json:"session_id"`
	Outcome   string `json:"outcome"`
}

// Event names for ReportEvent.
const (
	EventLoginFailed     = "login_failed"
	EventCodeWrong       = "code_wrong"
	EventCardTried       = "card_tried"
	EventCardDeclined    = "card_declined"
	EventSignupCompleted = "signup_completed"
)

// EventParams describes something that happened after you allowed a request.
type EventParams struct {
	Event     string
	SessionID string
	DeviceID  string
	IP        string
	Email     string
	Action    string
	CardHash  string
}

// EventResult is Ogbon's answer to ReportEvent.
type EventResult struct {
	OK    bool   `json:"ok"`
	Event string `json:"event"`
}

// WebhookEvent is a webhook from Ogbon.
type WebhookEvent struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	CreatedAt string         `json:"created_at"`
	Data      map[string]any `json:"data"`
}
