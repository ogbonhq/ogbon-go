package ogbon

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const testSecret = "ogb_sec_test_abcdefghijklmnopqrstuvwx"

type fakeOgbon struct {
	*httptest.Server
	mu       sync.Mutex
	requests []map[string]any
	paths    []string
	headers  []http.Header
	failWith int
	delay    time.Duration
}

var outcomePath = regexp.MustCompile(`^/v1/protect/sessions/([^/]+)/outcome$`)

func newFake(t *testing.T) *fakeOgbon {
	f := &fakeOgbon{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		data, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(data, &body)
		f.mu.Lock()
		f.requests = append(f.requests, body)
		f.paths = append(f.paths, r.URL.Path)
		f.headers = append(f.headers, r.Header.Clone())
		failWith, delay := f.failWith, f.delay
		f.mu.Unlock()
		send := func(status int, v any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(v)
		}
		if delay > 0 {
			time.Sleep(delay)
		}
		if failWith > 0 {
			send(failWith, map[string]any{"error": map[string]any{"code": "internal", "message": "Something went wrong."}})
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+testSecret {
			send(401, map[string]any{"error": map[string]any{"code": "invalid_secret_key", "message": "Invalid, revoked, or expired secret key."}})
			return
		}
		email, _ := body["email"].(string)
		switch {
		case r.URL.Path == "/v1/protect/verdicts" && strings.Contains(email, "+block@"):
			send(200, map[string]any{"verdict": "block", "session_id": "ses_test_b", "who": "bot", "rule": nil, "signals": []any{map[string]any{"key": "throwaway", "level": "high"}}})
		case r.URL.Path == "/v1/protect/verdicts" && strings.Contains(email, "+challenge@"):
			send(200, map[string]any{"verdict": "challenge", "session_id": "ses_test_c", "who": "person", "rule": nil, "signals": []any{}})
		case r.URL.Path == "/v1/protect/verdicts":
			send(200, map[string]any{"verdict": "allow", "session_id": "ses_test_a", "device_id": "dev_test_a", "who": "person", "action": body["action"], "platform": "web", "trust_tier": "wasm-verified", "rule": map[string]any{"id": "rul_1", "name": "Allow people"}, "signals": []any{}})
		case outcomePath.MatchString(r.URL.Path):
			id := outcomePath.FindStringSubmatch(r.URL.Path)[1]
			if s := body["status"]; s != "passed" && s != "failed" && s != "abandoned" {
				send(400, map[string]any{"error": map[string]any{"code": "invalid_status", "message": "Bad status."}})
			} else if id == "ses_missing" {
				send(404, map[string]any{"error": map[string]any{"code": "not_found", "message": "Session not found."}})
			} else {
				send(200, map[string]any{"ok": true, "session_id": id, "outcome": "Passed with an email code"})
			}
		case r.URL.Path == "/v1/protect/events":
			if body["event"] == "nope" {
				send(400, map[string]any{"error": map[string]any{"code": "invalid_event", "message": "Unknown event."}})
				return
			}
			send(200, map[string]any{"ok": true, "event": body["event"]})
		default:
			send(404, map[string]any{"error": map[string]any{"code": "not_found", "message": "Not an endpoint."}})
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeOgbon) last() (string, map[string]any, http.Header) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := len(f.requests) - 1
	return f.paths[n], f.requests[n], f.headers[n]
}

func (f *fakeOgbon) setFail(status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failWith = status
}

func (f *fakeOgbon) setDelay(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delay = d
}

func (f *fakeOgbon) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func client(t *testing.T, f *fakeOgbon, opts ...Option) *Client {
	c, err := NewClient(testSecret, append([]Option{WithBaseURL(f.URL + "/v1")}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewClientNeedsASecretKey(t *testing.T) {
	t.Setenv("OGBON_SECRET_KEY", "")
	if _, err := NewClient(""); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("want ErrAuthentication, got %v", err)
	}
	if _, err := NewClient("ogb_pub_live_x"); err == nil || !strings.Contains(err.Error(), "public key") {
		t.Fatalf("want public key error, got %v", err)
	}
	t.Setenv("OGBON_SECRET_KEY", testSecret)
	c, err := NewClient("")
	if err != nil || c.baseURL != DefaultBaseURL || c.timeout != 2*time.Second {
		t.Fatalf("unexpected client %+v %v", c, err)
	}
}

func TestVerdictSendsTheRequestAndMapsTheAnswer(t *testing.T) {
	f := newFake(t)
	v, err := client(t, f).Verdict(context.Background(), VerdictParams{Token: "otk_1", Action: "signup", Email: "ada@example.com", IP: "102.89.23.4"})
	if err != nil {
		t.Fatal(err)
	}
	if !v.Allowed() || v.SessionID != "ses_test_a" || v.DeviceID != "dev_test_a" || v.Who != "person" || v.Action != "signup" || v.Rule.Name != "Allow people" || v.Raw["trust_tier"] != "wasm-verified" {
		t.Fatalf("bad verdict %+v", v)
	}
	path, body, headers := f.last()
	if path != "/v1/protect/verdicts" || headers.Get("Authorization") != "Bearer "+testSecret || !strings.HasPrefix(headers.Get("User-Agent"), "ogbon-go/") {
		t.Fatalf("bad request %s %v", path, headers)
	}
	want := map[string]any{"token": "otk_1", "action": "signup", "email": "ada@example.com", "ip": "102.89.23.4"}
	if len(body) != len(want) {
		t.Fatalf("body %v", body)
	}
	for k, val := range want {
		if body[k] != val {
			t.Fatalf("body[%s] = %v", k, body[k])
		}
	}
}

func TestLinksAreScrambledBeforeTheyLeaveTheServer(t *testing.T) {
	f := newFake(t)
	c, err := NewClient(testSecret, WithBaseURL(f.URL+"/v1"))
	if err != nil {
		t.Fatal(err)
	}
	links := map[string]string{"phone": "+234 (801) 000-0001", "student_number": " ST-113  É ", "promo_code": ""}
	if _, err := c.Verdict(context.Background(), VerdictParams{Token: "otk_1", Links: links}); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(f.requests[0]["links"])
	want := `{"phone":"ab9fbad1473659f0e8dd42c06cd67ce0a32e160a118f26df2d626f57824de9e2","student_number":"dbfc7e51662cb7ec22debbc33179a40ca5213dc9bd9ee3715712b1014fd39bc5"}`
	if string(got) != want {
		t.Fatalf("links = %s, want %s", got, want)
	}
	if _, err := c.Verdict(context.Background(), VerdictParams{Token: "otk_1", Links: map[string]string{"phone": " "}}); err != nil {
		t.Fatal(err)
	}
	if _, sent := f.requests[1]["links"]; sent {
		t.Fatal("empty links were sent")
	}
}

func TestVerdictErrors(t *testing.T) {
	f := newFake(t)
	bad, _ := NewClient("ogb_sec_test_wrong", WithBaseURL(f.URL+"/v1"))
	_, err := bad.Verdict(context.Background(), VerdictParams{Token: "t"})
	var e *Error
	if !errors.Is(err, ErrAuthentication) || !errors.As(err, &e) || e.Status != 401 || e.Code != "invalid_secret_key" {
		t.Fatalf("want 401 invalid_secret_key, got %v", err)
	}
	f.setDelay(200 * time.Millisecond)
	_, err = client(t, f, WithTimeout(30*time.Millisecond)).Verdict(context.Background(), VerdictParams{Token: "t"})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("want timeout, got %v", err)
	}
}

func TestCheckNeverFails(t *testing.T) {
	f := newFake(t)
	c := client(t, f)
	ctx := context.Background()

	if v := c.Check(ctx, CheckParams{VerdictParams: VerdictParams{Action: "login"}}); !v.Challenged() || v.Fallback != FallbackMissingToken || f.count() != 0 {
		t.Fatalf("missing token: %+v", v)
	}
	if v := c.Check(ctx, CheckParams{VerdictParams: VerdictParams{Action: "api", IP: "1.2.3.4"}, AllowMissingToken: true}); !v.Allowed() {
		t.Fatalf("allow missing token: %+v", v)
	}
	if v := c.Check(ctx, CheckParams{VerdictParams: VerdictParams{Token: "t", Email: "a+block@example.com"}}); !v.Blocked() || v.Who != "bot" || v.Signals[0].Key != "throwaway" {
		t.Fatalf("block: %+v", v)
	}
	f.setFail(503)
	if v := c.Check(ctx, CheckParams{VerdictParams: VerdictParams{Token: "t"}}); v.Fallback != FallbackServerError {
		t.Fatalf("503: %+v", v)
	}
	f.setFail(0)
	f.setDelay(200 * time.Millisecond)
	if v := client(t, f, WithTimeout(30*time.Millisecond)).Check(ctx, CheckParams{VerdictParams: VerdictParams{Token: "t"}}); v.Fallback != FallbackTimeout {
		t.Fatalf("timeout: %+v", v)
	}
	f.setDelay(0)
	offline, _ := NewClient(testSecret, WithBaseURL("http://127.0.0.1:1/v1"))
	if v := offline.Check(ctx, CheckParams{VerdictParams: VerdictParams{Token: "t"}}); v.Fallback != FallbackNetworkError {
		t.Fatalf("offline: %+v", v)
	}
	bad, _ := NewClient("ogb_sec_test_wrong", WithBaseURL(f.URL+"/v1"))
	if v := bad.Check(ctx, CheckParams{VerdictParams: VerdictParams{Token: "t"}}); v.Fallback != FallbackInvalidSecretKey {
		t.Fatalf("bad key: %+v", v)
	}
	weird := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"hi":1}`)) }))
	defer weird.Close()
	wc, _ := NewClient(testSecret, WithBaseURL(weird.URL))
	if v := wc.Check(ctx, CheckParams{VerdictParams: VerdictParams{Token: "t"}}); v.Fallback != FallbackBadResponse {
		t.Fatalf("bad response: %+v", v)
	}
}

func TestReportOutcomeAndEvent(t *testing.T) {
	f := newFake(t)
	c := client(t, f)
	ctx := context.Background()
	res, err := c.ReportOutcome(ctx, "ses_test_c", OutcomeParams{Status: OutcomePassed, Kind: "email_otp", Attempts: 2, ElapsedMs: 8400})
	if err != nil || !res.OK || res.SessionID != "ses_test_c" || res.Outcome != "Passed with an email code" {
		t.Fatalf("%+v %v", res, err)
	}
	path, body, _ := f.last()
	if path != "/v1/protect/sessions/ses_test_c/outcome" || body["status"] != "passed" || body["elapsed_ms"] != float64(8400) || body["attempts"] != float64(2) {
		t.Fatalf("%s %v", path, body)
	}
	if _, err := c.ReportOutcome(ctx, "ses_missing", OutcomeParams{Status: OutcomeFailed}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
	if _, err := c.ReportOutcome(ctx, "ses_1", OutcomeParams{Status: "maybe"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("want invalid, got %v", err)
	}
	if _, err := c.ReportOutcome(ctx, "", OutcomeParams{Status: OutcomePassed}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("want invalid, got %v", err)
	}
	ev, err := c.ReportEvent(ctx, EventParams{Event: EventLoginFailed, SessionID: "ses_1", Email: "ada@example.com"})
	if err != nil || !ev.OK || ev.Event != "login_failed" {
		t.Fatalf("%+v %v", ev, err)
	}
	_, body, _ = f.last()
	if body["session_id"] != "ses_1" || body["email"] != "ada@example.com" || len(body) != 3 {
		t.Fatalf("%v", body)
	}
	if _, err := c.ReportEvent(ctx, EventParams{Event: "nope"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("want invalid, got %v", err)
	}
}

func TestProtectMiddleware(t *testing.T) {
	f := newFake(t)
	c := client(t, f)
	handler := func(mode ChallengeMode) http.Handler {
		return c.Protect(ProtectOptions{Action: "signup", OnChallenge: mode})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			v, _ := VerdictFromContext(r.Context())
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(map[string]any{"verdict": v.Verdict, "email_seen_by_handler": body["email"]})
		}))
	}
	post := func(h http.Handler, body string, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/signup", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set(TokenHeader, token)
		}
		req.RemoteAddr = "102.89.23.4:51234"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := post(handler(ChallengeReject), `{"email":"ada@example.com"}`, "otk_m1")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"verdict":"allow"`) || !strings.Contains(rec.Body.String(), `"email_seen_by_handler":"ada@example.com"`) {
		t.Fatalf("allow: %d %s", rec.Code, rec.Body)
	}
	_, body, _ := f.last()
	if body["token"] != "otk_m1" || body["ip"] != "102.89.23.4" || body["path"] != "/signup" || body["email"] != "ada@example.com" {
		t.Fatalf("sent %v", body)
	}
	for _, tc := range []struct{ body, token string }{
		{`{"email":"a+block@example.com"}`, "t"},
		{`{"email":"a+challenge@example.com"}`, "t"},
		{`{"email":"ada@example.com"}`, ""},
	} {
		rec := post(handler(ChallengeReject), tc.body, tc.token)
		if rec.Code != 403 || !strings.Contains(rec.Body.String(), "request_rejected") {
			t.Fatalf("reject %v: %d %s", tc, rec.Code, rec.Body)
		}
	}
	if rec := post(handler(ChallengeNext), `{"email":"a+challenge@example.com"}`, "t"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"verdict":"challenge"`) {
		t.Fatalf("challenge next: %d %s", rec.Code, rec.Body)
	}

	form := url.Values{"email": {"ada@example.com"}, "ogbonToken": {"otk_form"}}
	req := httptest.NewRequest(http.MethodPost, "/signup", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec = httptest.NewRecorder()
	handler(ChallengeReject).ServeHTTP(rec, req)
	if _, body, _ := f.last(); rec.Code != 200 || body["token"] != "otk_form" {
		t.Fatalf("form: %d %v", rec.Code, body)
	}
}

func TestVerifyWebhook(t *testing.T) {
	secret := "whsec_testsecret"
	payload := []byte(`{"id":"evt_1","type":"session.blocked","created_at":"2026-12-14T10:00:00Z","data":{"session_id":"ses_1"}}`)
	now := time.Now()
	sign := func(ts int64) string { return "t=" + itoa(ts) + ",v1=" + ComputeSignature(secret, ts, payload) }

	ev, err := VerifyWebhook(payload, sign(now.Unix()), secret, 0)
	if err != nil || ev.Type != "session.blocked" || ev.Data["session_id"] != "ses_1" {
		t.Fatalf("%+v %v", ev, err)
	}
	cases := map[string]struct {
		payload []byte
		header  string
		secret  string
		code    string
	}{
		"changed body": {append(payload, ' '), sign(now.Unix()), secret, "invalid_signature"},
		"wrong secret": {payload, sign(now.Unix()), "whsec_other", "invalid_signature"},
		"old":          {payload, sign(now.Unix() - 301), secret, "timestamp_out_of_range"},
		"malformed":    {payload, "garbage", secret, "malformed_signature"},
		"missing":      {payload, "", secret, "missing_signature"},
	}
	for name, tc := range cases {
		_, err := VerifyWebhook(tc.payload, tc.header, tc.secret, 0)
		var e *Error
		if !errors.Is(err, ErrSignature) || !errors.As(err, &e) || e.Code != tc.code {
			t.Errorf("%s: want %s, got %v", name, tc.code, err)
		}
	}
	if _, err := VerifyWebhook(payload, sign(now.Unix()-301), secret, -1); err != nil {
		t.Fatalf("tolerance off: %v", err)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }
