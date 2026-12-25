package chat

import (
	"encoding/hex"
	"encoding/json"
	"github.com/NaveLIL/veil/veil-server/internal/db"
	"github.com/google/uuid"
	"io"
	"net/http"
)

func (h *Handler) CircleProfile(w http.ResponseWriter, r *http.Request) {
	id, actor := r.PathValue("groupID"), r.Header.Get("X-User-ID")
	if actor == "" || uuid.Validate(id) != nil {
		writeJSON(w, 400, errorResp("invalid Circle"))
		return
	}
	if r.Method == http.MethodGet {
		p, err := h.svc.db.CircleProfile(r.Context(), id, actor)
		if err != nil {
			writeJSON(w, 403, errorResp("Circle unavailable"))
			return
		}
		writeJSON(w, 200, map[string]any{"conversation_id": id, "profile": p, "version": 1})
		return
	}
	var req struct {
		Action   string           `json:"action"`
		Target   string           `json:"target"`
		Identity string           `json:"identity_key"`
		Profile  db.CircleProfile `json:"profile"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(&struct{}{}) != io.EOF {
		writeJSON(w, 400, errorResp("invalid Circle request"))
		return
	}
	switch req.Action {
	case "promote", "demote":
		if uuid.Validate(req.Target) != nil {
			writeJSON(w, 400, errorResp("invalid member"))
			return
		}
	case "profile":
		if !req.Profile.Valid() {
			writeJSON(w, 400, errorResp("invalid profile"))
			return
		}
	default:
		writeJSON(w, 400, errorResp("invalid action"))
		return
	}
	key, decodeErr := hex.DecodeString(req.Identity)
	if decodeErr != nil || (req.Action != "profile" && len(key) != 32) {
		writeJSON(w, 400, errorResp("invalid Circle member"))
		return
	}
	if h.svc.db.ChangeCircle(r.Context(), id, actor, req.Action, req.Target, key, req.Profile) != nil {
		writeJSON(w, 403, errorResp("Circle denied or changed"))
		return
	}
	writeJSON(w, 200, map[string]string{"status": "updated"})
}
