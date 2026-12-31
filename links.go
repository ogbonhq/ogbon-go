package ogbon

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

var (
	phoneText        = regexp.MustCompile(`^[+\d\s().-]+$`)
	phonePunctuation = regexp.MustCompile(`[\s().-]`)
)

// tidy makes the same value written two ways, such as "ST-113" and "st-113 ", match.
func tidy(name, value string) string {
	text := strings.Join(strings.Fields(strings.ToLower(value)), " ")
	if strings.HasPrefix(name, "phone") && phoneText.MatchString(text) {
		return phonePunctuation.ReplaceAllString(text, "")
	}
	return text
}

// scrambleLinks scrambles each value with the secret key, so it leaves your server as something Ogbon can match but not read.
func scrambleLinks(links map[string]string, secretKey string) map[string]string {
	out := map[string]string{}
	for name, value := range links {
		if text := tidy(name, value); text != "" {
			mac := hmac.New(sha256.New, []byte(secretKey))
			mac.Write([]byte(text))
			out[name] = hex.EncodeToString(mac.Sum(nil))
		}
	}
	return out
}
