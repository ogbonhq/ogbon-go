# ogbon-go

Ogbon's server SDK for Go. It checks the tokens Ogbon's browser and mobile SDKs make, so your server only creates the
account, logs the person in or takes the payment when Ogbon allows it.

- Docs: https://docs.ogbon.com/sdks/go
- Go 1.21 and later. Standard library only.

## Install

```bash
go get github.com/ogbonhq/ogbon-go
```

## Check a request

```go
client, err := ogbon.NewClient("") // reads OGBON_SECRET_KEY
if err != nil {
	log.Fatal(err)
}

verdict := client.Check(r.Context(), ogbon.CheckParams{VerdictParams: ogbon.VerdictParams{
	Token:  r.Header.Get(ogbon.TokenHeader),
	Action: "signup",
	Email:  email,
	IP:     clientIP, // the end user's IP, not your server's
}})

switch verdict.Verdict {
case ogbon.Block:
	http.Error(w, "Sign up could not be completed", http.StatusForbidden)
	return
case ogbon.Challenge:
	askForOneTimeCode(w, verdict.SessionID)
	return
}
// ogbon.Allow: go ahead
```

`Check` never fails. If the token is missing, or Ogbon doesn't answer within two seconds, you get `challenge` and
`verdict.Fallback` says why. Use `client.Verdict` if you want the error.

## net/http middleware

```go
mux.Handle("POST /signup", client.Protect(ogbon.ProtectOptions{Action: "signup"})(signupHandler))

// In the handler:
verdict, _ := ogbon.VerdictFromContext(r.Context())
```

The middleware reads the email from a JSON or form body and puts the body back for your handler. Behind a proxy, set
`IP` in `ProtectOptions` to read the end user's address from your proxy's header. It works with any router that
takes `func(http.Handler) http.Handler`, such as chi.

## Challenges, events and webhooks

```go
client.ReportOutcome(ctx, verdict.SessionID, ogbon.OutcomeParams{Status: ogbon.OutcomePassed, Kind: "email_otp", Attempts: 1})
client.ReportEvent(ctx, ogbon.EventParams{Event: ogbon.EventLoginFailed, SessionID: verdict.SessionID, Email: email})

body, _ := io.ReadAll(r.Body)
event, err := ogbon.VerifyWebhook(body, r.Header.Get(ogbon.SignatureHeader), os.Getenv("OGBON_WEBHOOK_SECRET"), 0)
```

## Link the devices behind one attack

Pass `Links` with a number that says who someone is, such as a phone, student or application number. Ogbon uses it to find
the other devices in the same attack. The value is scrambled with your secret key before it leaves your server, so Ogbon
can match it but not read it. [Read the guide](https://ogbon.com/docs/guides/linking).

```go
client.Check(ctx, ogbon.CheckParams{VerdictParams: ogbon.VerdictParams{
	Token: token, Action: "signup", Email: email, IP: ip, Links: map[string]string{"phone": phone},
}})
```

## Testing

With a test secret key (`ogb_sec_test_...`), emails containing `+block@` get `block` and emails containing
`+challenge@` get `challenge`. Everything else gets `allow`.

## Licence

MIT
