// A sign-up endpoint protected by Ogbon. Run it with OGBON_SECRET_KEY set:
//
//	OGBON_SECRET_KEY=ogb_sec_test_... go run ./examples/nethttp
package main

import (
	"encoding/json"
	"log"
	"net/http"

	ogbon "github.com/ogbonhq/ogbon-go"
)

func main() {
	client, err := ogbon.NewClient("") // reads OGBON_SECRET_KEY
	if err != nil {
		log.Fatal(err)
	}

	signup := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verdict, _ := ogbon.VerdictFromContext(r.Context())
		log.Printf("signup allowed: session=%s who=%s", verdict.SessionID, verdict.Who)
		_ = json.NewEncoder(w).Encode(map[string]bool{"created": true})
	})

	mux := http.NewServeMux()
	mux.Handle("POST /signup", client.Protect(ogbon.ProtectOptions{Action: "signup"})(signup))
	log.Println("listening on :8080")
	log.Fatal(http.ListenAndServe(":8080", mux))
}
