package db

import "testing"

func TestRoomPinRequiresModerationAndHistory(t *testing.T) {
	basic := uint64(PermViewChannel | PermSendMessages)
	if reactionPermissions("📌") != basic || reactionPermissions("veil.pin.v1") != basic|PermManageMessages|PermReadMessageHistory {
		t.Fatal("room pin must be distinct from an ordinary reaction")
	}
}
