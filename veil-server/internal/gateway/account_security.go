package gateway

import (
	"context"

	pb "github.com/NaveLIL/veil/veil-server/pkg/proto/v1"
	"google.golang.org/protobuf/proto"
)

func (h *Hub) DeviceOnline(id string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for c := range h.deviceClients[id] {
		if !c.closing.Load() {
			return true
		}
	}
	return false
}

// In-flight admissions may have committed before the revocation, but not
// published yet. Keep this fence only until their handshake finishes.
func (h *Hub) EndDeviceSessions(id string) {
	var closeList []*Client
	h.mu.Lock()
	for c := range h.clients {
		if !c.authenticated {
			if c.revokedDuringHandshake == nil {
				c.revokedDuringHandshake = make(map[string]bool)
			}
			c.revokedDuringHandshake[id] = true
		} else if c.deviceID == id && c.markClosing() {
			closeList = append(closeList, c)
		}
	}
	h.mu.Unlock()
	for _, c := range closeList {
		c.closeTransportOnce()
	}
}

func (h *Hub) HidePresence(user string) {
	h.mu.RLock()
	var key []byte
	for c := range h.userClients[user] {
		key = append([]byte(nil), c.identityKey...)
		break
	}
	h.mu.RUnlock()
	if len(key) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(h.lifecycleContext(), h.budgets.Ephemeral)
	defer cancel()
	friends, err := h.chatSvc.DB().GetFriendIDs(ctx, user)
	if err != nil {
		return
	}
	data, err := proto.Marshal(&pb.Envelope{Payload: &pb.Envelope_PresenceUpdate{PresenceUpdate: &pb.PresenceUpdate{IdentityKey: key, Status: pb.PresenceStatus_PRESENCE_OFFLINE}}})
	if err == nil {
		for _, friend := range friends {
			h.sendToUser(friend, data)
		}
	}
}
