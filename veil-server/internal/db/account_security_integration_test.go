//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NaveLIL/veil/veil-server/internal/db"
)

func TestAccountPrivacyGatesNewContactsAndLimitsPresence(t *testing.T) {
	database := newInviteIntegrationDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	register := func(label byte) string {
		req := newWSAuthV3DBRequest(t, label, db.WSAuthV3AdmissionOpen, nil)
		req.AllowOpenRegistration = true
		result, err := database.AdmitWSAuthV3(ctx, req)
		if err != nil {
			t.Fatal(err)
		}
		return result.User.ID
	}
	a, b, c := register(0x14), register(0x15), register(0x16)
	p, err := database.ContactPrivacy(ctx, b)
	if err != nil || p.Direct != "everyone" || !p.Requests || !p.Presence {
		t.Fatalf("defaults: %+v %v", p, err)
	}
	p.Direct = "friends"
	p.Requests = false
	p.Presence = false
	if err = database.UpdateContactPrivacy(ctx, b, p); err != nil {
		t.Fatal(err)
	}
	if err = database.UpdateContactPrivacy(ctx, b, p); !errors.Is(err, db.ErrPrivacyConflict) {
		t.Fatal("stale policy accepted")
	}
	if _, _, err = database.CreateFriendRequest(ctx, a, b, nil); err == nil {
		t.Fatal("unexpected request")
	}
	if pending, err := database.HasPendingFriendRequest(ctx, a, b); err != nil || pending {
		t.Fatal("denied request persisted")
	}
	if _, _, err = database.FindOrCreateDM(ctx, a, b); !errors.Is(err, db.ErrContactUnavailable) {
		t.Fatalf("nonfriend: %v", err)
	}
	request, _, err := database.CreateFriendRequest(ctx, b, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = database.AcceptFriendRequest(ctx, request, a); err != nil {
		t.Fatal(err)
	}
	friends, err := database.GetFriends(ctx, a)
	if err != nil || len(friends) != 1 || friends[0].UserID != b || !friends[0].HidePresence {
		t.Fatalf("private presence: %+v %v", friends, err)
	}
	id, created, err := database.FindOrCreateDM(ctx, a, b)
	if err != nil || !created {
		t.Fatalf("friend: %v", err)
	}
	if _, _, err = database.FindOrCreateDM(ctx, c, b); !errors.Is(err, db.ErrContactUnavailable) {
		t.Fatal("unrelated account was allowed")
	}
	p.Revision++
	p.Direct = "nobody"
	if err = database.UpdateContactPrivacy(ctx, b, p); err != nil {
		t.Fatal(err)
	}
	saved, created, err := database.FindOrCreateDM(ctx, a, b)
	if err != nil || saved != id || created {
		t.Fatal("existing Direct was not preserved")
	}
	events, err := database.SecurityEvents(ctx, b)
	devices, dErr := database.AccountDevices(ctx, b)
	if err != nil || dErr != nil || len(events) != 1 || events[0].Kind != "linked" || len(devices) != 1 || devices[0].UserID != b {
		t.Fatal("incorrect account inventory")
	}
}
