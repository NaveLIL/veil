package servers

import (
	"github.com/NaveLIL/veil/veil-server/internal/nodeorigin"
	"net/http/httptest"
	"testing"
)

func TestGatewayUsesConfiguredOriginBehindTLSProxy(t *testing.T) {
	h := NewHandler(nil, nil, nil)
	origin, err := nodeorigin.ParseCanonical("https://chat.example:443")
	if err != nil {
		t.Fatal(err)
	}
	h.SetPublicOrigin(origin)
	r := httptest.NewRequest("POST", "http://internal.test:9000/v1/servers", nil)
	r.Header.Set("X-Forwarded-Host", "other.example")
	r.Header.Set("X-Forwarded-Proto", "http")
	if h.requestOrigin(r) != origin.String() || h.veilLinkShareURL(r, "abc", "xyz") != origin.String()+"/join/v1/abc#s=xyz" {
		t.Fatal("link and preview must use configured HTTPS origin")
	}
}
