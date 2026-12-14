package ogbon

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
)

type contextKey struct{}

// VerdictFromContext returns the verdict the Protect middleware put on the request's context.
func VerdictFromContext(ctx context.Context) (*Verdict, bool) {
	v, ok := ctx.Value(contextKey{}).(*Verdict)
	return v, ok
}

// ChallengeMode says what Protect does with a "challenge" verdict.
type ChallengeMode int

const (
	// ChallengeReject answers a challenge like a block. It is the default.
	ChallengeReject ChallengeMode = iota
	// ChallengeNext lets the handler run, so it can ask for a one-time code itself.
	ChallengeNext
)

// ProtectOptions configures Protect.
type ProtectOptions struct {
	// Action is the action this route protects, such as "signup".
	Action string
	// Email reads the email from the request. By default it's the "email" field of a JSON or form body.
	Email func(r *http.Request) string
	// IP reads the end user's IP. By default it's the host part of r.RemoteAddr: behind a proxy, set this.
	IP func(r *http.Request) string
	// AllowMissingToken asks Ogbon even when there is no token. By default a missing token gives "challenge".
	AllowMissingToken bool
	// OnChallenge says what to do with "challenge".
	OnChallenge ChallengeMode
	// OnReject answers a blocked or rejected request. By default: HTTP 403 with a message that doesn't say why.
	OnReject func(w http.ResponseWriter, r *http.Request, v *Verdict)
	// OnVerdict is called with every verdict, for logging. Don't log email addresses.
	OnVerdict func(r *http.Request, v *Verdict)
}

// Protect returns net/http middleware that only lets a request through when Ogbon allows it. The verdict is on the
// request's context: read it with VerdictFromContext.
func (c *Client) Protect(opts ProtectOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := r.Header.Get(TokenHeader)
			fields := bodyFields(r)
			if token == "" {
				token = fields["ogbonToken"]
			}
			email := fields["email"]
			if opts.Email != nil {
				email = opts.Email(r)
			}
			ip := remoteIP(r)
			if opts.IP != nil {
				ip = opts.IP(r)
			}
			v := c.Check(r.Context(), CheckParams{
				VerdictParams:     VerdictParams{Token: token, Action: opts.Action, Email: email, IP: ip, Path: r.URL.Path},
				AllowMissingToken: opts.AllowMissingToken,
			})
			if opts.OnVerdict != nil {
				opts.OnVerdict(r, v)
			}
			r = r.WithContext(context.WithValue(r.Context(), contextKey{}, v))
			if v.Allowed() || (v.Challenged() && opts.OnChallenge == ChallengeNext) {
				next.ServeHTTP(w, r)
				return
			}
			if opts.OnReject != nil {
				opts.OnReject(w, r, v)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"request_rejected","message":"Request could not be completed"}}`))
		})
	}
}

// bodyFields reads string fields from a JSON or form body and puts the body back for the handler.
func bodyFields(r *http.Request) map[string]string {
	out := map[string]string{}
	if r.Body == nil || r.Method == http.MethodGet || r.Method == http.MethodHead {
		return out
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch mediaType {
	case "application/json":
		data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(data))
		if err != nil {
			return out
		}
		var m map[string]any
		if json.Unmarshal(data, &m) == nil {
			for k, val := range m {
				if s, ok := val.(string); ok {
					out[k] = s
				}
			}
		}
	case "application/x-www-form-urlencoded", "multipart/form-data":
		out["email"] = r.FormValue("email")
		out["ogbonToken"] = r.FormValue("ogbonToken")
	}
	return out
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
