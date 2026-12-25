package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestContactPolicyRequiresCompleteAndBoundedSettings(t *testing.T) {
	const input = `{"direct":"friends","circle":"nobody","requests":false,"presence":false,"revision":0}`
	if p, ok := decodePrivacy(strings.NewReader(input)); !ok || p.Requests || p.Presence || p.Direct != "friends" || p.Circle != "nobody" {
		t.Fatal("valid policy rejected")
	}
	for _, bad := range []string{input + "{}", strings.Replace(input, "friends", "all", 1), strings.Replace(input, "false", "null", 1), strings.Replace(input, "0", "-1", 1), strings.Replace(input, "revision", "other", 1), "{}"} {
		if _, ok := decodePrivacy(strings.NewReader(bad)); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestAccountDetailsRequireAuthenticatedUser(t *testing.T) {
	h := new(Handler)
	for _, fn := range []http.HandlerFunc{h.AccountSecurity, h.SetContactPrivacy} {
		w := httptest.NewRecorder()
		fn(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != http.StatusUnauthorized || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing authentication or cache control")
		}
	}
}
