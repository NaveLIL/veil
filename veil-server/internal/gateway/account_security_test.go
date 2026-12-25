package gateway

import "testing"

func TestRevocationClosesAllMatchingSessionsAndFencesPublication(t *testing.T) {
	h := NewHub(nil, nil)
	closed := 0
	client := func(id string) *Client {
		c := &Client{userID: "owner", deviceID: id, closeFn: func() error { closed++; return nil }}
		h.clients[c] = true
		return c
	}
	current, one, two, late := client("current"), client("old"), client("old"), client("old")
	for _, c := range []*Client{current, one, two} {
		if !h.publishAuthenticatedClient(c, newPublicationGate()) {
			t.Fatal("publication failed")
		}
	}
	if !h.DeviceOnline("old") {
		t.Fatal("online device missing")
	}
	h.EndDeviceSessions("old")
	h.EndDeviceSessions("old")
	if closed != 2 || h.DeviceOnline("old") || !h.DeviceOnline("current") {
		t.Fatal("incorrect session cutoff")
	}
	if h.publishAuthenticatedClient(late, newPublicationGate()) {
		t.Fatal("revoked handshake published")
	}
}
