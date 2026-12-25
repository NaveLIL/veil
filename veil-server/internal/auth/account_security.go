package auth

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/NaveLIL/veil/veil-server/internal/db"
)

type AccountSessions interface {
	DeviceOnline(string) bool
	EndDeviceSessions(string)
	HidePresence(string)
}

func (h *Handler) SetAccountSessions(s AccountSessions) { h.sessions = s }

type privacyUpdate struct {
	Direct   string `json:"direct"`
	Circle   string `json:"circle"`
	Requests *bool  `json:"requests"`
	Presence *bool  `json:"presence"`
	Revision *int64 `json:"revision"`
}

func decodePrivacy(r io.Reader) (db.ContactPrivacy, bool) {
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	var in privacyUpdate
	valid := func(s string) bool { return s == "everyone" || s == "friends" || s == "nobody" }
	if d.Decode(&in) != nil || d.Decode(new(any)) != io.EOF || !valid(in.Direct) || !valid(in.Circle) || in.Requests == nil || in.Presence == nil || in.Revision == nil || *in.Revision < 0 {
		return db.ContactPrivacy{}, false
	}
	return db.ContactPrivacy{Direct: in.Direct, Circle: in.Circle, Requests: *in.Requests, Presence: *in.Presence, Revision: *in.Revision}, true
}

func (h *Handler) SetContactPrivacy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	uid := r.Header.Get("X-User-ID")
	if uid == "" {
		writeJSON(w, 401, errorResp("authentication required"))
		return
	}
	p, ok := decodePrivacy(r.Body)
	if !ok {
		writeJSON(w, 400, errorResp("invalid privacy settings"))
		return
	}
	if err := h.svc.db.UpdateContactPrivacy(r.Context(), uid, p); err != nil {
		if errors.Is(err, db.ErrPrivacyConflict) {
			writeJSON(w, http.StatusConflict, errorResp("refresh account settings"))
		} else {
			writeJSON(w, http.StatusServiceUnavailable, errorResp("account settings unavailable"))
		}
		return
	}
	if !p.Presence && h.sessions != nil {
		h.sessions.HidePresence(uid)
	}
	p.Revision++
	writeJSON(w, 200, p)
}

func (h *Handler) AccountSecurity(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	uid := r.Header.Get("X-User-ID")
	if uid == "" {
		writeJSON(w, 401, errorResp("authentication required"))
		return
	}
	ctx := r.Context()
	fail := func() { writeJSON(w, 503, errorResp("account overview unavailable")) }
	p, err := h.svc.db.ContactPrivacy(ctx, uid)
	if err != nil {
		fail()
		return
	}
	events, err := h.svc.db.SecurityEvents(ctx, uid)
	if err != nil {
		fail()
		return
	}
	devices, err := h.svc.db.AccountDevices(ctx, uid)
	if err != nil {
		fail()
		return
	}
	out := make([]any, 0, len(devices))
	for _, d := range devices {
		if d.UserID != uid {
			fail()
			return
		}
		seen := ""
		if d.LastSeen != nil {
			seen = d.LastSeen.UTC().Format(time.RFC3339)
		}
		out = append(out, map[string]any{"device": hex.EncodeToString(d.DeviceKey), "name": d.DeviceName, "seen": seen, "online": h.sessions != nil && h.sessions.DeviceOnline(d.ID), "status": d.Status})
	}
	writeJSON(w, 200, map[string]any{"privacy": p, "events": events, "devices": out})
}
