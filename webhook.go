package ogbon

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"
)

// SignatureHeader is the header Ogbon signs webhooks in: "t=<unix seconds>,v1=<hex HMAC-SHA256 of t.body>".
const SignatureHeader = "Ogbon-Signature"

// DefaultWebhookTolerance is how old a webhook may be.
const DefaultWebhookTolerance = 5 * time.Minute

// ComputeSignature returns the v1 signature Ogbon sends for a body.
func ComputeSignature(secret string, timestamp int64, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10) + "."))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyWebhook checks a webhook came from Ogbon and returns its event. Pass the raw request body exactly as it
// arrived, the Ogbon-Signature header and your endpoint's signing secret (whsec_...). A tolerance of 0 uses
// DefaultWebhookTolerance; a negative one turns the age check off.
func VerifyWebhook(payload []byte, header, secret string, tolerance time.Duration) (*WebhookEvent, error) {
	return verifyWebhookAt(payload, header, secret, tolerance, time.Now())
}

func verifyWebhookAt(payload []byte, header, secret string, tolerance time.Duration, now time.Time) (*WebhookEvent, error) {
	if secret == "" {
		return nil, newError(ErrSignature, 0, "missing_secret", "pass your webhook signing secret")
	}
	if header == "" {
		return nil, newError(ErrSignature, 0, "missing_signature", "the Ogbon-Signature header is missing")
	}
	var timestamp int64 = -1
	var signatures []string
	for _, part := range strings.Split(header, ",") {
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "t":
			if t, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64); err == nil {
				timestamp = t
			}
		case "v1":
			signatures = append(signatures, strings.ToLower(strings.TrimSpace(value)))
		}
	}
	if timestamp < 0 || len(signatures) == 0 {
		return nil, newError(ErrSignature, 0, "malformed_signature", "the Ogbon-Signature header is not in the form t=...,v1=...")
	}
	if tolerance == 0 {
		tolerance = DefaultWebhookTolerance
	}
	if tolerance > 0 && math.Abs(float64(now.Unix()-timestamp)) > tolerance.Seconds() {
		return nil, newError(ErrSignature, 0, "timestamp_out_of_range", "the webhook is too old; check your server's clock")
	}
	expected := []byte(ComputeSignature(secret, timestamp, payload))
	matched := false
	for _, sig := range signatures {
		if hmac.Equal([]byte(sig), expected) {
			matched = true
		}
	}
	if !matched {
		return nil, newError(ErrSignature, 0, "invalid_signature", "the webhook signature doesn't match; check the signing secret and that the body is raw")
	}
	var event WebhookEvent
	if err := json.Unmarshal(payload, &event); err != nil {
		return nil, newError(ErrSignature, 0, "invalid_body", "the webhook body is not JSON")
	}
	return &event, nil
}
