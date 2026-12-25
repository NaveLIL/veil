package db

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrCircleDenied = errors.New("circle change denied or membership changed")

type CircleProfile struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Avatar      int16  `json:"avatar"`
	Version     int64  `json:"version,string"`
}

func (p CircleProfile) Valid() bool {
	if p.Name == "" || strings.TrimSpace(p.Name) != p.Name || len(p.Name) > 100 || len(p.Description) > 512 || p.Avatar < 0 || p.Avatar > 7 || p.Version < 1 {
		return false
	}
	for _, value := range []string{p.Name, p.Description} {
		if !utf8.ValidString(value) || strings.IndexFunc(value, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) }) >= 0 {
			return false
		}
	}
	return true
}

func (d *DB) CircleProfile(ctx context.Context, id, actor string) (CircleProfile, error) {
	var p CircleProfile
	err := d.Pool.QueryRow(ctx, `SELECT c.name,c.circle_description,c.circle_avatar,c.circle_profile_version
 FROM conversations c JOIN conversation_members m ON c.id=m.conversation_id
 WHERE c.id=$1::uuid AND c.conv_type=1 AND m.user_id=$2::uuid`, id, actor).Scan(&p.Name, &p.Description, &p.Avatar, &p.Version)
	return p, err
}

// Serialize ACL checks with changes to the member list and the epoch head.
// No public role mutation can assign or remove the signing owner.
func (d *DB) ChangeCircle(ctx context.Context, id, actor, action, target string, key []byte, profile CircleProfile) error {
	tx, err := d.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var kind int16
	if err = tx.QueryRow(ctx, "SELECT conv_type FROM conversations WHERE id=$1::uuid FOR UPDATE", id).Scan(&kind); err != nil || kind != 1 {
		return ErrCircleDenied
	}
	role := func(user string) (int16, error) {
		var v int16
		e := tx.QueryRow(ctx, "SELECT role FROM conversation_members WHERE conversation_id=$1::uuid AND user_id=$2::uuid FOR UPDATE", id, user).Scan(&v)
		return v, e
	}
	own, err := role(actor)
	if err != nil || own < 0 || own > 2 {
		return ErrCircleDenied
	}
	if action == "profile" {
		if own < 1 || !profile.Valid() {
			return ErrCircleDenied
		}
		tag, e := tx.Exec(ctx, `UPDATE conversations SET name=$2,circle_description=$3,circle_avatar=$4,
   circle_profile_version=circle_profile_version+1 WHERE id=$1::uuid AND circle_profile_version=$5`, id, profile.Name, profile.Description, profile.Avatar, profile.Version)
		if e != nil {
			return e
		}
		if tag.RowsAffected() != 1 {
			return ErrCircleDenied
		}
		return tx.Commit(ctx)
	}
	if action != "remove" {
		var match bool
		if len(key) != 32 || tx.QueryRow(ctx, "SELECT identity_key=$2 FROM users WHERE id=$1::uuid FOR SHARE", target, key).Scan(&match) != nil || !match {
			return ErrCircleDenied
		}
	}
	other, lookup := role(target)
	switch action {
	case "add":
		if authorizeContact(ctx, tx, actor, target, true) != nil {
			return ErrCircleDenied
		}
		if own < 1 || !errors.Is(lookup, pgx.ErrNoRows) {
			return ErrCircleDenied
		}
		var count int
		if tx.QueryRow(ctx, "SELECT COUNT(*) FROM conversation_members WHERE conversation_id=$1::uuid", id).Scan(&count) != nil || count >= 33 {
			return ErrCircleDenied
		}
		_, err = tx.Exec(ctx, "INSERT INTO conversation_members(conversation_id,user_id,role) VALUES($1::uuid,$2::uuid,0)", id, target)
	case "remove":
		if lookup != nil || other == 2 || other < 0 || (actor != target && own <= other) {
			return ErrCircleDenied
		}
		_, err = tx.Exec(ctx, "DELETE FROM conversation_members WHERE conversation_id=$1::uuid AND user_id=$2::uuid", id, target)
	case "promote", "demote":
		desired := int16(1)
		if action == "demote" {
			desired = 0
		}
		if own != 2 || lookup != nil || actor == target || other != 1-desired {
			return ErrCircleDenied
		}
		_, err = tx.Exec(ctx, "UPDATE conversation_members SET role=$3 WHERE conversation_id=$1::uuid AND user_id=$2::uuid", id, target, desired)
	default:
		return ErrCircleDenied
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Called only after verification against the preceding signed policy and the
// exact roster. Keep the visible owner and authority to sign future changes
// in the same transaction so a lost HTTP response cannot split the two.
func moveCircleOwner(ctx context.Context, tx pgx.Tx, id, actor, previous, next string) error {
	if previous == next {
		return nil
	}
	if actor != previous {
		return ErrMembershipEpochUnauthorized
	}
	tag, err := tx.Exec(ctx, `UPDATE conversation_members SET role=CASE WHEN user_id=$2::uuid THEN 1 ELSE 2 END
 WHERE conversation_id=$1::uuid AND ((user_id=$2::uuid AND role=2) OR (user_id=$3::uuid AND role IN (0,1)))`, id, previous, next)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 2 {
		return ErrMembershipEpochUnauthorized
	}
	return nil
}
