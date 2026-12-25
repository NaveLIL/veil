package db

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

var (
	ErrContactUnavailable = errors.New("contact request unavailable")
	ErrPrivacyConflict    = errors.New("privacy revision conflict")
)

type ContactPrivacy struct {
	Direct   string `json:"direct"`
	Circle   string `json:"circle"`
	Requests bool   `json:"requests"`
	Presence bool   `json:"presence"`
	Revision int64  `json:"revision"`
}

func (db *DB) ContactPrivacy(ctx context.Context, user string) (ContactPrivacy, error) {
	var p ContactPrivacy
	err := db.Pool.QueryRow(ctx, "SELECT direct_policy,circle_policy,accept_friends,show_presence,privacy_revision FROM users WHERE id=$1::uuid", user).Scan(&p.Direct, &p.Circle, &p.Requests, &p.Presence, &p.Revision)
	return p, err
}

func (db *DB) UpdateContactPrivacy(ctx context.Context, user string, p ContactPrivacy) error {
	tag, err := db.Pool.Exec(ctx, `UPDATE users SET direct_policy=$2,circle_policy=$3,accept_friends=$4,show_presence=$5,privacy_revision=privacy_revision+1 WHERE id=$1::uuid AND privacy_revision=$6`, user, p.Direct, p.Circle, p.Requests, p.Presence, p.Revision)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrPrivacyConflict
	}
	return nil
}

// Lock the recipient policy until the membership or new Direct has committed.
func authorizeContact(ctx context.Context, tx pgx.Tx, actor, target string, circle bool) error {
	var policy string
	err := tx.QueryRow(ctx, `SELECT CASE WHEN $2 THEN circle_policy ELSE direct_policy END FROM users WHERE id=$1::uuid FOR SHARE`, target, circle).Scan(&policy)
	if err != nil {
		return err
	}
	if policy == "everyone" {
		return nil
	}
	if policy == "friends" {
		var friends bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM friendships WHERE user_id_1=LEAST($1::uuid,$2::uuid) AND user_id_2=GREATEST($1::uuid,$2::uuid))`, actor, target).Scan(&friends)
		if err != nil {
			return err
		}
		if friends {
			return nil
		}
	}
	return ErrContactUnavailable
}

// Keep only recent events. Neither IP addresses nor credentials enter this journal.
func recordSecurityEvent(ctx context.Context, tx pgx.Tx, user, device, kind string) error {
	_, err := tx.Exec(ctx, "INSERT INTO account_security_events(user_id,device_id,kind) VALUES($1::uuid,$2::uuid,$3)", user, device, kind)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM account_security_events WHERE user_id=$1::uuid AND sequence <= (SELECT sequence FROM account_security_events WHERE user_id=$1::uuid ORDER BY sequence DESC OFFSET 50 LIMIT 1)`, user)
	return err
}

type SecurityEvent struct {
	Device string `json:"device"`
	Kind   string `json:"kind"`
	At     string `json:"at"`
}

func (db *DB) SecurityEvents(ctx context.Context, user string) ([]SecurityEvent, error) {
	rows, err := db.Pool.Query(ctx, `SELECT encode(d.device_key,'hex'),e.kind,to_char(e.occurred_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"') FROM account_security_events e JOIN devices d ON d.id=e.device_id AND d.user_id=e.user_id WHERE e.user_id=$1::uuid ORDER BY e.sequence DESC LIMIT 50`, user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	events := make([]SecurityEvent, 0)
	for rows.Next() {
		var event SecurityEvent
		if err := rows.Scan(&event.Device, &event.Kind, &event.At); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

type AccountDevice struct {
	Device
	Status int16
}

// Include legacy devices without a binding and fetch only the public status.
func (db *DB) AccountDevices(ctx context.Context, uid string) ([]AccountDevice, error) {
	rows, err := db.Pool.Query(ctx, `SELECT d.id,d.user_id,d.device_key,d.device_name,d.last_seen,COALESCE(v.binding_status,4)
        FROM devices d
        LEFT JOIN device_binding_heads h ON h.device_id=d.id
        LEFT JOIN device_binding_versions v ON v.device_id=d.id AND v.binding_version=h.binding_version
        WHERE d.user_id=$1::uuid ORDER BY d.last_seen DESC NULLS LAST,d.id LIMIT 257`, uid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var devices []AccountDevice
	for rows.Next() {
		if len(devices) >= 256 {
			return nil, errors.New("device list exceeds overview limit")
		}
		var d AccountDevice
		if err := rows.Scan(&d.ID, &d.UserID, &d.DeviceKey, &d.DeviceName, &d.LastSeen, &d.Status); err != nil {
			return nil, err
		}
		devices = append(devices, d)
	}
	return devices, rows.Err()
}
