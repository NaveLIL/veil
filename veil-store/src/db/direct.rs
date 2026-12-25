//! Direct preferences are scoped to a server and an authenticated peer.
//! Saved items point at existing messages and never retain copies of their text.
use super::*;
use rusqlite::params;

#[cfg(test)]
mod tests {
    use super::*;
    const O: &str = "https://chat.example:443";
    const C: &str = "2cd0f210-51f4-4b0e-a928-2918d3000000";
    const P: &str = "3cd0f210-51f4-4b0e-a928-2918d3000000";
    const ME: &str = "4cd0f210-51f4-4b0e-a928-2918d3000000";
    const M: &str = "5cd0f210-51f4-4b0e-a928-2918d3000000";
    const K: [u8; 32] = [14; 32];
    fn seed() -> VeilDb {
        let db = VeilDb::open_memory(&[12; 32]).unwrap();
        db.conn.execute("INSERT INTO conversations(id,server_origin,conv_type,peer_user_id,peer_identity_key) VALUES(?1,?2,0,?3,?4)",params![C,O,P,K]).unwrap();
        db.insert_message(
            M,
            C,
            &K,
            "Пример https://example.test/",
            false,
            Some(1),
            None,
        )
        .unwrap();
        db
    }
    #[test]
    fn privacy_is_origin_scoped_and_cancels_only_unsent_reads() {
        let db = seed();
        db.require_direct_outgoing_allowed(C).unwrap();
        db.queue_delivery(M).unwrap();
        let delivery = db.pending_receipts(O).unwrap();
        assert_eq!(delivery.len(), 1);
        db.queue_visible_reads(O, C, &[M.into()]).unwrap();
        assert_ne!(db.pending_receipts(O).unwrap(), delivery);
        db.save_desktop_privacy(O, false, true).unwrap();
        assert_eq!(
            db.desktop_privacy("https://other.test:443").unwrap(),
            (true, false)
        );
        assert_eq!(db.desktop_privacy(O).unwrap(), (false, true));
        assert!(db.require_direct_outgoing_allowed(C).is_err());
        db.queue_visible_reads(O, C, &[M.into()]).unwrap();
        assert_eq!(db.pending_receipts(O).unwrap(), delivery);
        db.save_desktop_privacy(O, true, false).unwrap();
        db.require_direct_outgoing_allowed(C).unwrap();
        assert_eq!(db.pending_receipts(O).unwrap(), delivery);
    }

    #[test]
    fn preferences_require_exact_origin_peer_and_key_and_do_not_lift_blocks() {
        let db = seed();
        assert!(db
            .set_direct_preference("https://wrong.test:443", C, P, &K, "muted")
            .is_err());
        assert!(db
            .set_direct_preference(O, C, P, &[16; 32], "block")
            .is_err());
        assert!(db.set_direct_preference(O, C, ME, &K, "block").is_err());
        assert!(db.set_direct_preference(O, C, P, &K, "bad").is_err());
        db.queue_delivery(M).unwrap();
        db.set_direct_preference(O, C, P, &K, "block").unwrap();
        db.set_direct_preference(O, C, P, &K, "pin").unwrap();
        db.set_direct_preference(O, C, P, &K, "all").unwrap();
        assert_eq!(db.direct_alert(O, C, None).unwrap(), None);
        db.queue_visible_reads(O, C, &[M.into()]).unwrap();
        assert!(db.pending_receipts(O).unwrap().is_empty());
        assert!(db.require_direct_outgoing_allowed(C).is_err());
        db.conn
            .execute(
                "UPDATE conversations SET peer_identity_key=?1",
                [[17u8; 32]],
            )
            .unwrap();
        assert!(!db.direct_blocked(C).unwrap());
        assert!(!db.direct_preferences(O, C).unwrap().pinned);
        db.conn
            .execute(
                "UPDATE conversations SET conv_type=1,peer_identity_key=?1",
                [K],
            )
            .unwrap();
        assert!(!db.direct_blocked(C).unwrap());
        assert!(db.direct_preferences(O, C).is_err());
        assert!(db.direct_library(O, C, ME, "files", "", None).is_err());
    }
    #[test]
    fn only_current_participants_can_pin_and_control_rows_never_surface() {
        let db = seed();
        let library = |tab| db.direct_library(O, C, ME, tab, "", None).unwrap().ids;
        db.add_reaction(M, C, "veil.direct.pin.v1", "stranger")
            .unwrap();
        assert!(library("pins").is_empty());
        assert!(db.direct_marks(O, C, ME).unwrap().is_empty());
        db.add_reaction(M, P, "veil.direct.pin.v1", "peer").unwrap();
        db.save_direct_message(O, C, M, true).unwrap();
        assert_eq!(
            db.direct_marks(O, C, ME).unwrap(),
            vec![(M.to_owned(), true, false, true)]
        );
        assert_eq!(library("links"), vec![M]);
        assert!(db
            .save_direct_message("https://wrong.test:443", C, M, true)
            .is_err());
        db.discard_blocked_direct(ME, C, &K, Some(9)).unwrap();
        assert!(db.is_receipt(ME).unwrap());
        assert!(!db.direct_message_visible(C, ME).unwrap());
        assert!(db.save_direct_message(O, C, ME, true).is_err());
        assert_eq!(library("search"), vec![M]);
        db.conn
            .execute("UPDATE messages SET expires_at='2001-01-01 00:00:00'", [])
            .unwrap();
        for tab in ["search", "links", "saved", "pins"] {
            assert!(library(tab).is_empty());
        }
        assert!(db.direct_marks(O, C, ME).unwrap().is_empty());
        db.conn.execute("DELETE FROM messages", []).unwrap();
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM direct_saved_v1", [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }
    #[test]
    fn sparse_search_and_full_pages_continue_without_repeats() {
        let db = seed();
        for i in 1..=135 {
            db.insert_message(
                &format!("2cd0f210-51f4-4b0e-a928-{i:012}"),
                C,
                &K,
                "later",
                false,
                Some(i),
                None,
            )
            .unwrap();
        }
        let page = |q: &str, b| db.direct_library(O, C, ME, "search", q, b).unwrap();
        let first = page("ПРИМЕР", None);
        assert!(first.ids.is_empty() && first.next.is_some());
        assert_eq!(page("пример", first.next).ids, vec![M]);
        let all = page("", None);
        assert_eq!(all.ids.len(), 24);
        assert!(page("", all.next)
            .ids
            .iter()
            .all(|id| !all.ids.contains(id)));
        assert!(db
            .direct_library(O, C, ME, "search", &"x".repeat(513), None)
            .is_err());
        assert!(db.direct_library(O, C, ME, "unknown", "", None).is_err());
    }
}

fn error(e: rusqlite::Error) -> String {
    format!("Direct storage: {e}")
}

#[derive(Debug, PartialEq)]
pub struct Preferences {
    pub pinned: bool,
    pub blocked: bool,
    pub mode: String,
}

pub struct LibraryPage {
    pub ids: Vec<String>,
    pub next: Option<i64>,
}

impl VeilDb {
    // A transport loss cannot turn a durable, replayable text into a
    // manually retryable failure. Only advertise a retry with a live outbox row.
    pub fn direct_retry_pending(
        &self,
        origin: &str,
        conversation: &str,
        message: &str,
    ) -> Result<bool, String> {
        self.conn.query_row("SELECT EXISTS(SELECT 1 FROM direct_message_outbox_v1 q
            JOIN conversations c ON c.id=q.conversation_id
            JOIN messages m ON m.id=q.local_message_id AND m.conversation_id=c.id
            WHERE q.local_message_id=?1 AND c.id=?2 AND c.server_origin=?3
            AND q.canonical_server_origin=c.server_origin AND c.conv_type=0 AND c.peer_user_id=q.peer_user_id
            AND c.peer_identity_key=q.peer_identity_key AND q.state=0 AND q.exact_send_message_payload IS NOT NULL
            AND m.is_outgoing=1 AND m.status=0 AND m.msg_type<>6)",
            params![message,conversation,origin],|r|r.get(0)).map_err(error)
    }
    pub fn direct_message_visible(&self, id: &str, message: &str) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM messages WHERE conversation_id=?1 AND id=?2
        AND status IN (1,2,3) AND plaintext IS NOT NULL AND msg_type<>6
        AND (expires_at IS NULL OR datetime(expires_at)>datetime('now')))",
                params![id, message],
                |r| r.get(0),
            )
            .map_err(error)
    }
    pub fn direct_preferences(&self, origin: &str, id: &str) -> Result<Preferences, String> {
        validate_canonical_server_origin(origin)?;
        self.conn
            .query_row(
                "SELECT COALESCE(p.pinned,0), COALESCE(p.blocked,0), COALESCE(p.mode,'all')
             FROM conversations c LEFT JOIN direct_preferences_v1 p ON p.origin=c.server_origin
               AND p.peer_id=c.peer_user_id AND p.peer_key=c.peer_identity_key
             WHERE c.id=?1 AND c.server_origin=?2 AND c.conv_type=0",
                params![id, origin],
                |r| {
                    Ok(Preferences {
                        pinned: r.get(0)?,
                        blocked: r.get(1)?,
                        mode: r.get(2)?,
                    })
                },
            )
            .map_err(error)
    }

    pub fn direct_blocked(&self, id: &str) -> Result<bool, String> {
        self.conn.query_row("SELECT EXISTS(SELECT 1 FROM conversations c JOIN direct_preferences_v1 p
            ON p.origin=c.server_origin AND p.peer_id=c.peer_user_id AND p.peer_key=c.peer_identity_key
            WHERE c.id=?1 AND c.conv_type=0 AND p.blocked=1)",[id],|r|r.get(0)).map_err(error)
    }

    /// Both settings belong to this account database and the authenticated node.
    pub fn desktop_privacy(&self, origin: &str) -> Result<(bool, bool), String> {
        self.conn
            .query_row(
                "SELECT share_reads,verified_only FROM desktop_privacy_v1 WHERE origin=?1",
                [origin],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map(|v| v.unwrap_or((true, false)))
            .map_err(error)
    }

    pub fn save_desktop_privacy(
        &self,
        origin: &str,
        reads: bool,
        verified: bool,
    ) -> Result<(), String> {
        let tx = self.conn.unchecked_transaction().map_err(error)?;
        tx.execute("INSERT INTO desktop_privacy_v1(origin,share_reads,verified_only) VALUES(?1,?2,?3)
            ON CONFLICT(origin) DO UPDATE SET share_reads=excluded.share_reads,verified_only=excluded.verified_only",
            params![origin,reads,verified]).map_err(error)?;
        if !reads {
            // Cancel read intents that have not yet been sealed. Never rewrite an authenticated outbox frame.
            tx.execute("UPDATE direct_receipt_queue_v1 SET requested=2 WHERE requested=3 AND queued<3 AND message_id IN
              (SELECT m.id FROM messages m JOIN conversations c ON m.conversation_id=c.id WHERE c.server_origin=?1)",[origin]).map_err(error)?;
        }
        tx.commit().map_err(error)
    }

    pub fn require_direct_outgoing_allowed(&self, id: &str) -> Result<(), String> {
        let peer = self
            .conn
            .query_row(
                "SELECT c.server_origin,c.peer_user_id,c.peer_identity_key FROM conversations c
            JOIN desktop_privacy_v1 p ON p.origin=c.server_origin
            WHERE c.id=?1 AND c.conv_type=0 AND p.verified_only=1",
                [id],
                |r| {
                    Ok(ProfileLocator {
                        canonical_server_origin: r.get(0)?,
                        user_id: r.get(1)?,
                        identity_key: r.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(error)?;
        if let Some(peer) = peer {
            if self.local_identity_verification(&peer)?
                != LocalIdentityVerification::VerifiedOnThisDevice
            {
                return Err("Compare the contact fingerprint before sending on this device".into());
            }
        }
        if self.direct_blocked(id)? {
            return Err("Direct is blocked on this device".into());
        }
        Ok(())
    }

    /// Change one field at a time. A stale preference write cannot lift a block.
    pub fn set_direct_preference(
        &self,
        origin: &str,
        id: &str,
        peer: &str,
        key: &[u8],
        action: &str,
    ) -> Result<Preferences, String> {
        validate_canonical_uuid("Direct peer", peer)?;
        let tx = self.conn.unchecked_transaction().map_err(error)?;
        let mut pref = self.direct_preferences(origin, id)?;
        match action {
            "pin" => pref.pinned = true,
            "unpin" => pref.pinned = false,
            "block" => pref.blocked = true,
            "unblock" => pref.blocked = false,
            "all" | "muted" | "replies" => pref.mode = action.to_owned(),
            _ => return Err("Unknown Direct preference".into()),
        }
        let changed=tx.execute("INSERT INTO direct_preferences_v1(origin,peer_id,peer_key,pinned,blocked,mode)
            SELECT server_origin,peer_user_id,peer_identity_key,?5,?6,?7 FROM conversations
            WHERE id=?1 AND server_origin=?2 AND conv_type=0 AND peer_user_id=?3 AND peer_identity_key=?4
            ON CONFLICT(origin,peer_id,peer_key) DO UPDATE SET
            pinned=excluded.pinned,blocked=excluded.blocked,mode=excluded.mode",
            params![id,origin,peer,key,pref.pinned,pref.blocked,pref.mode]).map_err(error)?;
        if changed != 1 {
            return Err("Direct identity changed".into());
        }
        if pref.blocked {
            tx.execute("DELETE FROM direct_receipt_queue_v1 WHERE message_id IN
                (SELECT m.id FROM messages m JOIN conversations c ON c.id=m.conversation_id
                  WHERE c.server_origin=?1 AND c.peer_user_id=?2 AND c.peer_identity_key=?3 AND c.conv_type=0)",
                params![origin,peer,key]).map_err(error)?;
        }
        tx.commit().map_err(error)?;
        Ok(pref)
    }

    pub fn direct_alert(
        &self,
        origin: &str,
        id: &str,
        reply: Option<&str>,
    ) -> Result<Option<&'static str>, String> {
        let pref = self.direct_preferences(origin, id)?;
        if pref.blocked || pref.mode == "muted" {
            return Ok(None);
        }
        if let Some(target) = reply {
            let mine:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM messages WHERE
             id=?1 AND conversation_id=?2 AND is_outgoing=1 AND status IN (1,2,3)
             AND msg_type<>6 AND plaintext IS NOT NULL AND (expires_at IS NULL OR datetime(expires_at)>datetime('now')))",
             params![target,id],|r|r.get(0)).map_err(error)?;
            if mine {
                return Ok(Some("reply"));
            }
        }
        Ok((pref.mode == "all").then_some("message"))
    }

    // Keep only the same invisible replay marker used for authenticated control
    // frames. Called inside the receive savepoint, after advancing the session.
    pub fn discard_blocked_direct(
        &self,
        id: &str,
        conversation: &str,
        sender: &[u8; 32],
        timestamp: Option<i64>,
    ) -> Result<(), String> {
        let changed=self.conn.execute(
            "INSERT INTO messages(id,conversation_id,sender_key,plaintext,is_outgoing,status,server_timestamp,msg_type)
             SELECT ?1,?2,?3,'',0,2,?4,6 FROM conversations WHERE id=?2 AND conv_type=0
             AND peer_identity_key=?3 AND server_origin IS NOT NULL",params![id,conversation,sender,timestamp]).map_err(error)?;
        if changed != 1 {
            return Err("Direct peer mismatch".into());
        }
        Ok(())
    }

    pub fn save_direct_message(
        &self,
        origin: &str,
        id: &str,
        message: &str,
        save: bool,
    ) -> Result<(), String> {
        self.direct_preferences(origin, id)?;
        validate_canonical_uuid("Direct saved message", message)?;
        if !save {
            self.conn
                .execute(
                    "DELETE FROM direct_saved_v1 WHERE conversation_id=?1 AND message_id=?2",
                    params![id, message],
                )
                .map_err(error)?;
        } else {
            let n = self
                .conn
                .execute(
                    "INSERT INTO direct_saved_v1(conversation_id,message_id)
              SELECT conversation_id,id FROM messages WHERE id=?2 AND conversation_id=?1
              AND status IN (1,2,3) AND msg_type<>6 AND plaintext IS NOT NULL
              AND (expires_at IS NULL OR datetime(expires_at)>datetime('now'))
              ON CONFLICT(message_id) DO UPDATE SET conversation_id=excluded.conversation_id",
                    params![id, message],
                )
                .map_err(error)?;
            if n != 1 {
                return Err("Message is unavailable".into());
            }
        }
        Ok(())
    }

    pub fn direct_marks(
        &self,
        origin: &str,
        id: &str,
        user: &str,
    ) -> Result<Vec<(String, bool, bool, bool)>, String> {
        self.direct_preferences(origin, id)?;
        validate_canonical_uuid("Direct account", user)?;
        let mut stmt=self.conn.prepare(
            "SELECT m.id,s.message_id IS NOT NULL,MAX(CASE WHEN r.user_id=?2 THEN 1 ELSE 0 END),
             MAX(CASE WHEN r.user_id=c.peer_user_id THEN 1 ELSE 0 END)
             FROM messages m JOIN conversations c ON c.id=m.conversation_id
             LEFT JOIN direct_saved_v1 s ON s.message_id=m.id AND s.conversation_id=m.conversation_id
             LEFT JOIN reactions r ON r.message_id=m.id AND r.emoji='veil.direct.pin.v1' AND r.user_id IN (?2,c.peer_user_id)
             WHERE m.conversation_id=?1 AND (r.user_id IS NOT NULL OR s.message_id IS NOT NULL)
             AND m.status IN (1,2,3) AND m.msg_type<>6 AND m.plaintext IS NOT NULL
             AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now')) GROUP BY m.id"
        ).map_err(error)?;
        let rows = stmt
            .query_map(params![id, user], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .map_err(error)?;
        rows.collect::<rusqlite::Result<_>>().map_err(error)
    }

    // No external index, links or network lookups. Bound each scan so even
    // sparse Unicode searches release the client lock between batches.
    pub fn direct_library(
        &self,
        origin: &str,
        id: &str,
        user: &str,
        tab: &str,
        query: &str,
        before: Option<i64>,
    ) -> Result<LibraryPage, String> {
        self.direct_preferences(origin, id)?;
        validate_canonical_uuid("Direct account", user)?;
        if query.len() > 512 || before.is_some_and(|v| v <= 0) {
            return Err("Invalid library request".into());
        }
        let filter=match tab {
            "search" => "1",
            "saved" => "EXISTS(SELECT 1 FROM direct_saved_v1 s WHERE s.message_id=m.id AND s.conversation_id=m.conversation_id)",
            "pins" => "EXISTS(SELECT 1 FROM reactions r WHERE r.message_id=m.id AND r.emoji='veil.direct.pin.v1' AND r.user_id IN (?3,c.peer_user_id))",
            "photos" => "EXISTS(SELECT 1 FROM message_attachments_v1 a WHERE a.message_id=m.id AND a.detected_mime LIKE 'image/%')",
            "files" => "EXISTS(SELECT 1 FROM message_attachments_v1 a WHERE a.message_id=m.id)",
            "links" => "(instr(lower(m.plaintext),'https://')>0 OR instr(lower(m.plaintext),'http://')>0)",
            _ => return Err("Unknown Direct library".into()),
        };
        let needle = query.trim().to_lowercase();
        let mut stmt=self.conn.prepare(&format!("SELECT m.rowid,m.id,m.plaintext,
             (SELECT group_concat(a.file_name,char(10)) FROM message_attachments_v1 a WHERE a.message_id=m.id)
             FROM messages m JOIN conversations c ON c.id=m.conversation_id
             WHERE m.conversation_id=?1 AND m.rowid<?2 AND m.status IN (1,2,3) AND m.msg_type<>6
             AND m.plaintext IS NOT NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now'))
             AND ({filter}) ORDER BY m.rowid DESC LIMIT 129")).map_err(error)?;
        let mut rows = if tab == "pins" {
            stmt.query(params![id, before.unwrap_or(i64::MAX), user])
        } else {
            stmt.query(params![id, before.unwrap_or(i64::MAX)])
        }
        .map_err(error)?;
        let mut page = LibraryPage {
            ids: Vec::new(),
            next: None,
        };
        let mut cursor = None;
        let mut scanned = 0;
        while let Some(row) = rows.next().map_err(error)? {
            if page.ids.len() >= 24 || scanned >= 128 {
                page.next = cursor;
                break;
            }
            scanned += 1;
            cursor = Some(row.get(0).map_err(error)?);
            if needle.is_empty()
                || row
                    .get::<_, String>(2)
                    .map_err(error)?
                    .to_lowercase()
                    .contains(&needle)
                || row
                    .get::<_, Option<String>>(3)
                    .map_err(error)?
                    .is_some_and(|v| v.to_lowercase().contains(&needle))
            {
                page.ids.push(row.get(1).map_err(error)?);
            }
        }
        Ok(page)
    }
}
