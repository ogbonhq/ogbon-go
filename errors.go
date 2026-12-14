package ogbon

import (
	"errors"
	"fmt"
)

// Kinds of error. Test for them with errors.Is:
//
//	if errors.Is(err, ogbon.ErrAuthentication) { ... }
var (
	// ErrAuthentication means the secret key is missing, revoked or wrong (HTTP 401).
	ErrAuthentication = errors.New("ogbon: authentication failed")
	// ErrInvalidRequest means the request was not valid (HTTP 400).
	ErrInvalidRequest = errors.New("ogbon: invalid request")
	// ErrNotFound means the thing asked for doesn't exist, such as an unknown session (HTTP 404).
	ErrNotFound = errors.New("ogbon: not found")
	// ErrRateLimit means too many requests (HTTP 429).
	ErrRateLimit = errors.New("ogbon: rate limited")
	// ErrAPI means Ogbon had a problem (HTTP 5xx) or sent something that wasn't JSON.
	ErrAPI = errors.New("ogbon: api error")
	// ErrConnection means Ogbon could not be reached.
	ErrConnection = errors.New("ogbon: connection error")
	// ErrTimeout means Ogbon didn't answer in time.
	ErrTimeout = errors.New("ogbon: timeout")
	// ErrSignature means a webhook's signature didn't match, or it was too old.
	ErrSignature = errors.New("ogbon: invalid webhook signature")
)

// Error is the error every call returns. Kind is one of the Err values above.
type Error struct {
	Kind    error
	Status  int    // HTTP status from Ogbon, or 0
	Code    string // Ogbon's error code, such as "invalid_secret_key", or "timeout"
	Message string
}

func (e *Error) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("ogbon: %s (%d %s)", e.Message, e.Status, e.Code)
	}
	return fmt.Sprintf("ogbon: %s (%s)", e.Message, e.Code)
}

func (e *Error) Unwrap() error { return e.Kind }

func newError(kind error, status int, code, message string) *Error {
	return &Error{Kind: kind, Status: status, Code: code, Message: message}
}
