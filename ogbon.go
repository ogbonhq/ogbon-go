// Package ogbon is Ogbon's server SDK for Go. It checks Agent protection tokens, reports challenge outcomes and
// events, and verifies webhooks.
//
//	client, err := ogbon.NewClient(os.Getenv("OGBON_SECRET_KEY"))
//	verdict := client.Check(ctx, ogbon.CheckParams{VerdictParams: ogbon.VerdictParams{
//		Token: r.Header.Get("X-Ogbon-Token"), Action: "signup", Email: email, IP: ip,
//	}})
//	if !verdict.Allowed() { ... }
//
// Docs: https://docs.ogbon.com/sdks/go
package ogbon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Version is this SDK's version.
const Version = "1.1.0"

// DefaultBaseURL is Ogbon's API.
const DefaultBaseURL = "https://api.ogbon.com/v1"

// DefaultTimeout is how long to wait for Ogbon. Ogbon recommends treating no answer within two seconds as a challenge.
const DefaultTimeout = 2 * time.Second

// TokenHeader is the header the browser and mobile SDKs' token travels in.
const TokenHeader = "X-Ogbon-Token"

// Client talks to Ogbon. It is safe to use from many goroutines.
type Client struct {
	secretKey  string
	baseURL    string
	timeout    time.Duration
	httpClient *http.Client
}

// Option changes a Client.
type Option func(*Client)

// WithBaseURL points the client at another API address.
func WithBaseURL(u string) Option { return func(c *Client) { c.baseURL = strings.TrimRight(u, "/") } }

// WithTimeout changes how long to wait for Ogbon. The default is two seconds.
func WithTimeout(d time.Duration) Option { return func(c *Client) { c.timeout = d } }

// WithHTTPClient uses your own *http.Client.
func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.httpClient = h } }

// NewClient makes a client with your secret key (ogb_sec_...). An empty key reads OGBON_SECRET_KEY.
func NewClient(secretKey string, opts ...Option) (*Client, error) {
	key := strings.TrimSpace(secretKey)
	if key == "" {
		key = strings.TrimSpace(os.Getenv("OGBON_SECRET_KEY"))
	}
	if key == "" {
		return nil, newError(ErrAuthentication, 0, "missing_secret_key", "pass your secret key or set OGBON_SECRET_KEY")
	}
	if strings.HasPrefix(key, "ogb_pub_") {
		return nil, newError(ErrAuthentication, 0, "invalid_secret_key", "that's your public key; the server SDK needs your secret key, which starts with ogb_sec_")
	}
	base := os.Getenv("OGBON_API_URL")
	if base == "" {
		base = DefaultBaseURL
	}
	c := &Client{secretKey: key, baseURL: strings.TrimRight(base, "/"), timeout: DefaultTimeout, httpClient: &http.Client{}}
	for _, opt := range opts {
		opt(c)
	}
	return c, nil
}

// Verdict asks Ogbon for a verdict and returns an *Error if Ogbon can't answer. Use Check for the version that never
// fails and treats a failure as "challenge".
func (c *Client) Verdict(ctx context.Context, p VerdictParams) (*Verdict, error) {
	body := map[string]any{}
	put(body, "token", p.Token)
	put(body, "action", p.Action)
	put(body, "email", p.Email)
	put(body, "ip", p.IP)
	put(body, "path", p.Path)
	put(body, "user_agent", p.UserAgent)
	put(body, "card_hash", p.CardHash)
	if p.Params != nil {
		body["params"] = p.Params
	}
	if links := scrambleLinks(p.Links, c.secretKey); len(links) > 0 {
		body["links"] = links
	}

	raw, err := c.post(ctx, "/protect/verdicts", body)
	if err != nil {
		return nil, err
	}
	var v Verdict
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, newError(ErrAPI, 0, "bad_response", "Ogbon's answer was not a verdict")
	}
	if v.Verdict != Allow && v.Verdict != Challenge && v.Verdict != Block {
		return nil, newError(ErrAPI, 0, "bad_response", "Ogbon's answer had no verdict")
	}
	if v.Signals == nil {
		v.Signals = []Signal{}
	}
	_ = json.Unmarshal(raw, &v.Raw)
	return &v, nil
}

// Check asks Ogbon for a verdict and never fails. With no token (unless AllowMissingToken is set), or when Ogbon
// doesn't answer within the timeout, the verdict is "challenge" and Fallback says why.
func (c *Client) Check(ctx context.Context, p CheckParams) *Verdict {
	if p.Token == "" && !p.AllowMissingToken {
		return fallback(FallbackMissingToken)
	}
	v, err := c.Verdict(ctx, p.VerdictParams)
	if err != nil {
		return fallback(reasonFor(err))
	}
	return v
}

// ReportOutcome tells Ogbon how a challenge ended, so the session in the dashboard shows it.
func (c *Client) ReportOutcome(ctx context.Context, sessionID string, p OutcomeParams) (*OutcomeResult, error) {
	if sessionID == "" {
		return nil, newError(ErrInvalidRequest, 0, "missing_session_id", "pass the session_id from the verdict")
	}
	body := map[string]any{"status": p.Status}
	put(body, "kind", p.Kind)
	put(body, "outcome", p.Outcome)
	if p.Attempts > 0 {
		body["attempts"] = p.Attempts
	}
	if p.ElapsedMs > 0 {
		body["elapsed_ms"] = p.ElapsedMs
	}
	raw, err := c.post(ctx, "/protect/sessions/"+url.PathEscape(sessionID)+"/outcome", body)
	if err != nil {
		return nil, err
	}
	var out OutcomeResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, newError(ErrAPI, 0, "bad_response", "Ogbon's answer was not JSON")
	}
	return &out, nil
}

// ReportEvent tells Ogbon what happened after you allowed a request, such as a wrong password or a declined card.
func (c *Client) ReportEvent(ctx context.Context, p EventParams) (*EventResult, error) {
	body := map[string]any{"event": p.Event}
	put(body, "session_id", p.SessionID)
	put(body, "device_id", p.DeviceID)
	put(body, "ip", p.IP)
	put(body, "email", p.Email)
	put(body, "action", p.Action)
	put(body, "card_hash", p.CardHash)
	raw, err := c.post(ctx, "/protect/events", body)
	if err != nil {
		return nil, err
	}
	var out EventResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, newError(ErrAPI, 0, "bad_response", "Ogbon's answer was not JSON")
	}
	return &out, nil
}

func (c *Client) post(ctx context.Context, path string, body map[string]any) ([]byte, error) {
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, newError(ErrInvalidRequest, 0, "invalid_body", err.Error())
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(payload))
	if err != nil {
		return nil, newError(ErrConnection, 0, "network_error", err.Error())
	}
	req.Header.Set("Authorization", "Bearer "+c.secretKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ogbon-go/"+Version)
	req.Header.Set("X-Ogbon-SDK", "go/"+Version)

	res, err := c.httpClient.Do(req)
	if err != nil {
		var netErr net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()) {
			return nil, newError(ErrTimeout, 0, "timeout", fmt.Sprintf("Ogbon didn't answer within %s", c.timeout))
		}
		return nil, newError(ErrConnection, 0, "network_error", err.Error())
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, newError(ErrTimeout, 0, "timeout", fmt.Sprintf("Ogbon didn't answer within %s", c.timeout))
		}
		return nil, newError(ErrConnection, 0, "network_error", err.Error())
	}

	if res.StatusCode >= 200 && res.StatusCode < 300 {
		if !json.Valid(data) {
			return nil, newError(ErrAPI, res.StatusCode, "bad_response", "Ogbon's answer was not JSON")
		}
		return data, nil
	}

	var apiErr struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &apiErr)
	code := apiErr.Error.Code
	if code == "" {
		code = fmt.Sprintf("http_%d", res.StatusCode)
	}
	msg := apiErr.Error.Message
	if msg == "" {
		msg = fmt.Sprintf("Ogbon answered HTTP %d", res.StatusCode)
	}
	kind := ErrAPI
	switch {
	case res.StatusCode == 401 || res.StatusCode == 403:
		kind = ErrAuthentication
	case res.StatusCode == 404:
		kind = ErrNotFound
	case res.StatusCode == 429:
		kind = ErrRateLimit
	case res.StatusCode >= 400 && res.StatusCode < 500:
		kind = ErrInvalidRequest
	}
	return nil, newError(kind, res.StatusCode, code, msg)
}

func put(m map[string]any, key, value string) {
	if value != "" {
		m[key] = value
	}
}

func fallback(reason string) *Verdict {
	return &Verdict{Verdict: Challenge, Signals: []Signal{}, Fallback: reason}
}

func reasonFor(err error) string {
	var e *Error
	if errors.As(err, &e) && e.Code == "bad_response" {
		return FallbackBadResponse
	}
	switch {
	case errors.Is(err, ErrTimeout):
		return FallbackTimeout
	case errors.Is(err, ErrConnection):
		return FallbackNetworkError
	case errors.Is(err, ErrAuthentication):
		return FallbackInvalidSecretKey
	case errors.Is(err, ErrRateLimit):
		return FallbackRateLimited
	case errors.Is(err, ErrInvalidRequest), errors.Is(err, ErrNotFound):
		return FallbackInvalidRequest
	}
	return FallbackServerError
}
