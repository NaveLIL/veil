//! Desktop message state. A server ACK only binds a local id to an accepted
//! server id. Delivered and Read require a separate authenticated peer frame.
use super::*;
use rusqlite::params;

const BATCH: usize = 48;
pub const RECEIPT_PREFIX: &str = "\u{1e}veil.receipt.1/";
pub struct Receipt<'a> {
    level: u8,
    ids: Vec<&'a str>,
}

impl Receipt<'_> {
    pub fn targets(&self) -> &[&str] {
        &self.ids
    }

    pub fn is_read(&self) -> bool {
        self.level == 3
    }
}

pub fn parse_receipt(text: &str) -> Option<Receipt<'_>> {
    let (kind, body) = text.strip_prefix(RECEIPT_PREFIX)?.split_once('/')?;
    let level = match kind {
        "delivered" => 2,
        "read" => 3,
        _ => return None,
    };
    if body.len() > BATCH * 37 {
        return None;
    }
    let ids: Vec<_> = body.split(',').collect();
    if ids.len() > BATCH
        || ids
            .iter()
            .any(|s| validate_canonical_uuid("receipt target", s).is_err())
        || ids.iter().collect::<HashSet<_>>().len() != ids.len()
    {
        return None;
    }
    Some(Receipt { level, ids })
}

fn error(e: rusqlite::Error) -> String {
    format!("local messaging state: {e}")
}

/// Commit the logical receipt in the same transaction as the immutable
/// encrypted Direct outbox payload. A reconnect can replay those exact bytes.
pub(super) fn commit_receipt(
    tx: &Transaction<'_>,
    input: &DirectMessageOutboxEnqueueV1,
    frame: Receipt<'_>,
) -> Result<(), String> {
    for id in frame.ids {
        let n = tx
            .execute(
                "UPDATE direct_receipt_queue_v1 SET queued=?1 WHERE message_id=?2
            AND requested>=?1 AND queued<?1 AND EXISTS (
                SELECT 1 FROM messages m JOIN conversations c ON c.id=m.conversation_id
                WHERE m.id=?2 AND m.conversation_id=?3 AND m.is_outgoing=0
                AND m.msg_type<>6 AND c.conv_type=0 AND c.peer_identity_key=m.sender_key
                AND c.server_origin=?4)",
                params![
                    frame.level,
                    id,
                    input.conversation_id,
                    input.scope.canonical_server_origin
                ],
            )
            .map_err(error)?;
        if n != 1 {
            return Err("Direct receipt no longer matches pending messages".into());
        }
    }
    tx.execute(
        "UPDATE messages SET msg_type=6, plaintext='' WHERE id=?1",
        [&input.local_message_id],
    )
    .map_err(error)?;
    Ok(())
}

impl VeilDb {
    pub fn room_alert_mode(&self, origin: &str, room: &str) -> Result<String, String> {
        validate_canonical_server_origin(origin)?;
        validate_canonical_uuid("room conversation", room)?;
        self.conn
            .query_row(
                "SELECT COALESCE(a.mode, 'all') FROM conversations c LEFT JOIN room_alerts_v1 a
             ON a.origin=c.server_origin AND a.conversation_id=c.id
             WHERE c.id=?1 AND c.server_origin=?2 AND c.conv_type IN (1,2)",
                params![room, origin],
                |row| row.get(0),
            )
            .map_err(|_| "room scope unavailable".into())
    }

    pub fn set_room_alert_mode(&self, origin: &str, room: &str, mode: &str) -> Result<(), String> {
        self.room_alert_mode(origin, room)?;
        if !matches!(mode, "all" | "mentions" | "muted") {
            return Err("invalid alert mode".into());
        }
        let updated = self.conn.execute(
            "INSERT INTO room_alerts_v1 (origin, conversation_id, mode)
             SELECT server_origin, id, ?3 FROM conversations WHERE server_origin=?1 AND id=?2 AND conv_type IN (1,2)
             ON CONFLICT(origin,conversation_id) DO UPDATE SET mode=excluded.mode",
            params![origin,room,mode]
        ).map_err(|e| format!("save room alert preference: {e}"))?;
        if updated != 1 {
            return Err("room scope unavailable".into());
        }
        Ok(())
    }

    /// Live arrivals only. Reply IDs are untrusted until resolved locally in
    /// this exact Room. Names and display aliases never address a notification.
    pub fn room_alert(
        &self,
        origin: &str,
        room: &str,
        user: &str,
        text: &str,
        reply: Option<&str>,
    ) -> Result<Option<&'static str>, String> {
        validate_canonical_uuid("room recipient", user)?;
        let mode = self.room_alert_mode(origin, room)?;
        if mode == "muted" {
            return Ok(None);
        }
        if text.contains(&format!("<@{user}>")) {
            return Ok(Some("mention"));
        }
        if let Some(target) = reply {
            let mine: bool = self.conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM messages WHERE id=?1 AND conversation_id=?2
                 AND is_outgoing=1 AND status IN (1,2,3) AND msg_type<>6 AND plaintext IS NOT NULL)",
                params![target,room], |row| row.get(0)
            ).map_err(|_| "reply not verified".to_string())?;
            if mine {
                return Ok(Some("reply"));
            }
        }
        Ok((mode == "all").then_some("message"))
    }

    /// Only persisted, accessible plaintext may enter the pin tray. Resolve
    /// actor IDs against the current authorized Space directory in the UI.
    pub fn room_pins(
        &self,
        origin: &str,
        room: &str,
    ) -> Result<Vec<(String, Vec<String>)>, String> {
        self.room_alert_mode(origin, room)?;
        let mut query=self.conn.prepare(
            "SELECT m.id,group_concat(r.user_id) FROM messages m
             JOIN conversations c ON c.id=m.conversation_id
             JOIN reactions r ON r.message_id=m.id AND r.emoji=CASE c.conv_type WHEN 1 THEN 'veil.circle.pin.v1' ELSE 'veil.pin.v1' END
               AND length(r.user_id)=36 AND instr(r.user_id,',')=0
             WHERE m.conversation_id=?1 AND m.msg_type<>6 AND m.status IN (1,2,3)
             AND m.plaintext IS NOT NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now'))
             GROUP BY m.id ORDER BY m.server_timestamp DESC,m.id DESC LIMIT 100"
        ).map_err(|e|e.to_string())?;
        let mut rows = query.query([room]).map_err(|e| e.to_string())?;
        let mut pins = Vec::new();
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let id: String = row.get(0).map_err(|e| e.to_string())?;
            let actors: String = row.get(1).map_err(|e| e.to_string())?;
            validate_canonical_uuid("pinned message", &id)?;
            let actors = actors
                .split(',')
                .map(|id| {
                    validate_canonical_uuid("pin author", id)?;
                    Ok::<_, String>(id.to_owned())
                })
                .collect::<Result<Vec<_>, _>>()?;
            pins.push((id, actors));
        }
        Ok(pins)
    }

    pub fn save_draft(
        &self,
        origin: &str,
        conversation: &str,
        text: &str,
        reply: Option<&str>,
    ) -> Result<(), String> {
        if text.len() > 64 * 1024 {
            return Err("draft too long".into());
        }
        if text.is_empty() && reply.is_none() {
            self.conn
                .execute(
                    "DELETE FROM composer_drafts_v1 WHERE origin=?1 AND conversation_id=?2",
                    params![origin, conversation],
                )
                .map_err(error)?;
            return Ok(());
        }
        let changed=self.conn.execute(
            "INSERT INTO composer_drafts_v1(origin,conversation_id,body,reply_id)
             SELECT ?1,?2,?3,?4 FROM conversations c WHERE c.id=?2 AND c.server_origin=?1
                AND (?4 IS NULL OR EXISTS(SELECT 1 FROM messages WHERE id=?4 AND conversation_id=?2 AND msg_type<>6))
             ON CONFLICT(origin,conversation_id) DO UPDATE SET body=excluded.body,reply_id=excluded.reply_id",
             params![origin,conversation,text,reply]).map_err(error)?;
        if changed != 1 {
            return Err("draft does not belong to this conversation".into());
        }
        Ok(())
    }

    pub fn draft(
        &self,
        origin: &str,
        conversation: &str,
    ) -> Result<Option<(String, Option<String>)>, String> {
        self.conn
            .query_row(
                "SELECT d.body,d.reply_id FROM composer_drafts_v1 d
            JOIN conversations c ON c.id=d.conversation_id AND c.server_origin=d.origin
            WHERE d.origin=?1 AND d.conversation_id=?2",
                params![origin, conversation],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(error)
    }

    pub fn is_receipt(&self, id: &str) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM messages WHERE id=?1 AND msg_type=6)",
                [id],
                |r| r.get(0),
            )
            .map_err(error)
    }

    /// Call inside the existing authenticated receive savepoint, before
    /// publishing the message or touching the unread count.
    pub fn accept_direct_receipt(
        &self,
        id: &str,
        conversation: &str,
        sender: &[u8; 32],
        timestamp: Option<i64>,
        frame: Receipt<'_>,
    ) -> Result<(), String> {
        let changed=self.conn.execute(
            "INSERT INTO messages(id,conversation_id,sender_key,plaintext,is_outgoing,status,server_timestamp,msg_type)
              SELECT ?1,?2,?3,'',0,2,?4,6 FROM conversations WHERE id=?2 AND conv_type=0
                AND peer_identity_key=?3 AND server_origin IS NOT NULL",params![id,conversation,sender,timestamp]).map_err(error)?;
        if changed != 1 {
            return Err("receipt from an unbound Direct peer".into());
        }
        for target in frame.ids {
            let changed=self.conn.execute("UPDATE messages SET status=MAX(status,?1)
                WHERE conversation_id=?2 AND id=?3 AND is_outgoing=1 AND msg_type<>6 AND status IN (1,2,3)",
                params![frame.level,conversation,target]).map_err(error)?;
            if changed == 0 {
                // Peer traffic can overtake an ACK on reconnect. Retain only
                // bounded hints while this Direct actually has pending sends.
                self.conn.execute("INSERT INTO direct_early_receipts_v1(conversation_id,message_id,sender_key,level)
                    SELECT ?1,?2,?3,?4 WHERE EXISTS (SELECT 1 FROM messages
                      WHERE conversation_id=?1 AND is_outgoing=1 AND status=0 AND msg_type<>6)
                    ON CONFLICT(conversation_id,message_id) DO UPDATE SET level=MAX(level,excluded.level)
                    WHERE sender_key=excluded.sender_key",params![conversation,target,sender,frame.level]).map_err(error)?;
            }
        }
        self.conn.execute("DELETE FROM direct_early_receipts_v1 WHERE conversation_id=?1 AND rowid NOT IN (
            SELECT rowid FROM direct_early_receipts_v1 WHERE conversation_id=?1 ORDER BY rowid DESC LIMIT 256)",[conversation]).map_err(error)?;
        Ok(())
    }

    pub fn queue_delivery(&self, id: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO direct_receipt_queue_v1(message_id,requested)
            SELECT m.id,2 FROM messages m JOIN conversations c ON c.id=m.conversation_id
            WHERE m.id=?1 AND c.conv_type=0 AND m.is_outgoing=0 AND m.msg_type<>6
              AND c.server_origin IS NOT NULL AND m.sender_key=c.peer_identity_key",
                [id],
            )
            .map_err(error)?;
        Ok(())
    }

    pub fn queue_visible_reads(
        &self,
        origin: &str,
        conversation: &str,
        ids: &[String],
    ) -> Result<(), String> {
        if !self.desktop_privacy(origin)?.0 {
            return Ok(());
        }
        if ids.len() > 200 {
            return Err("too many visible messages".into());
        }
        let tx = self.conn.unchecked_transaction().map_err(error)?;
        for id in ids {
            tx.execute("UPDATE direct_receipt_queue_v1 SET requested=3 WHERE message_id=?1
              AND requested=2 AND EXISTS (SELECT 1 FROM messages m JOIN conversations c ON c.id=m.conversation_id
                WHERE m.id=?1 AND m.conversation_id=?2 AND c.server_origin=?3 AND c.conv_type=0
                AND m.is_outgoing=0 AND m.sender_key=c.peer_identity_key AND m.msg_type<>6)",
              params![id,conversation,origin]).map_err(error)?;
        }
        tx.commit().map_err(error)
    }

    pub fn pending_receipts(&self, origin: &str) -> Result<Vec<(String, String)>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT m.conversation_id,q.requested,q.message_id
            FROM direct_receipt_queue_v1 q JOIN messages m ON m.id=q.message_id
            JOIN conversations c ON c.id=m.conversation_id
            WHERE q.requested>q.queued AND c.server_origin=?1 AND c.conv_type=0
                AND m.is_outgoing=0 AND c.peer_identity_key=m.sender_key AND m.msg_type<>6
            ORDER BY q.rowid LIMIT 256",
            )
            .map_err(error)?;
        let rows = stmt
            .query_map([origin], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, u8>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(error)?;
        let mut batches: Vec<(String, u8, Vec<String>)> = Vec::new();
        for row in rows {
            let (conv, level, id) = row.map_err(error)?;
            if let Some((_, _, ids)) = batches
                .iter_mut()
                .find(|(c, l, ids)| c == &conv && *l == level && ids.len() < BATCH)
            {
                ids.push(id)
            } else {
                batches.push((conv, level, vec![id]))
            }
        }
        Ok(batches
            .into_iter()
            .map(|(c, l, ids)| {
                let kind = if l == 3 { "read" } else { "delivered" };
                (c, format!("{RECEIPT_PREFIX}{kind}/{}", ids.join(",")))
            })
            .collect())
    }
}

pub(super) fn apply_early_receipt(conn: &Connection, id: &str) -> Result<(), String> {
    conn.execute("UPDATE messages SET status=COALESCE((
        SELECT r.level FROM direct_early_receipts_v1 r JOIN conversations c ON c.id=r.conversation_id
        WHERE r.message_id=?1 AND r.conversation_id=messages.conversation_id
          AND r.sender_key=c.peer_identity_key AND c.conv_type=0),status)
        WHERE id=?1 AND status=1 AND is_outgoing=1 AND msg_type<>6",[id]).map_err(error)?;
    conn.execute(
        "DELETE FROM direct_early_receipts_v1 WHERE message_id=?1",
        [id],
    )
    .map_err(error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const ORIGIN: &str = "https://chat.example:443";
    const CID: &str = "2cd0f210-51f4-4b0e-a928-2918d3000000";
    const ID: &str = "1cd0f210-51f4-4b0e-a928-000000000001";
    const SENDER: [u8; 32] = [17; 32];

    fn seed(db: &VeilDb) {
        db.conn
            .execute(
                "INSERT INTO conversations(id,server_origin,conv_type,peer_identity_key)
            VALUES (?1,?2,0,?3)",
                params![CID, ORIGIN, SENDER],
            )
            .unwrap();
    }
    #[test]
    fn room_activity_is_origin_scoped_and_replies_address_only_local_authors() {
        let db = VeilDb::open_memory(&[0x31; 32]).unwrap();
        seed(&db);
        assert!(db.set_room_alert_mode(ORIGIN, CID, "all").is_err());
        db.conn
            .execute(
                "UPDATE conversations SET conv_type=2,peer_identity_key=NULL",
                [],
            )
            .unwrap();
        db.insert_message(ID, CID, &SENDER, "one", true, Some(1), None)
            .unwrap();
        assert_eq!(db.room_alert_mode(ORIGIN, CID).unwrap(), "all");
        assert!(db
            .set_room_alert_mode("https://other.test:443", CID, "muted")
            .is_err());
        assert!(db.set_room_alert_mode(ORIGIN, CID, "nope").is_err());
        db.set_room_alert_mode(ORIGIN, CID, "mentions").unwrap();
        assert_eq!(
            db.room_alert(ORIGIN, CID, CID, "@everyone", None).unwrap(),
            None
        );
        assert_eq!(
            db.room_alert(ORIGIN, CID, CID, &format!("<@{ID}>"), None)
                .unwrap(),
            None
        );
        assert_eq!(
            db.room_alert(ORIGIN, CID, CID, &format!("<@{CID}>"), None)
                .unwrap(),
            Some("mention")
        );
        assert_eq!(
            db.room_alert(ORIGIN, CID, CID, "two", Some(ID)).unwrap(),
            Some("reply")
        );
        assert_eq!(
            db.room_alert(ORIGIN, CID, CID, "two", Some(CID)).unwrap(),
            None
        );
        db.set_room_alert_mode(ORIGIN, CID, "muted").unwrap();
        assert_eq!(
            db.room_alert(ORIGIN, CID, CID, &format!("<@{CID}>"), Some(ID))
                .unwrap(),
            None
        );
        db.add_reaction(ID, CID, "veil.pin.v1", "member").unwrap();
        assert_eq!(
            db.room_pins(ORIGIN, CID).unwrap(),
            vec![(ID.to_owned(), vec![CID.to_owned()])]
        );
        assert!(db.room_pins("https://other.test:443", CID).is_err());
        db.conn
            .execute("UPDATE messages SET msg_type=6", [])
            .unwrap();
        assert!(db.room_pins(ORIGIN, CID).unwrap().is_empty());
        db.conn
            .execute(
                "UPDATE conversations SET server_origin='https://other.test:443'",
                [],
            )
            .unwrap();
        assert_eq!(
            db.room_alert_mode("https://other.test:443", CID).unwrap(),
            "all"
        );
    }

    #[test]
    fn encrypted_drafts_reopen_and_follow_their_original_conversation() {
        let path = std::env::temp_dir().join(format!("veil-draft-{}.db", uuid::Uuid::new_v4()));
        let key = [83; 32];
        {
            let db = VeilDb::open(&path, &key).unwrap();
            seed(&db);
            db.insert_message(ID, CID, &SENDER, "root", false, Some(12), None)
                .unwrap();
            db.save_draft(ORIGIN, CID, "secret unfinished message", Some(ID))
                .unwrap();
        }
        let db = VeilDb::open(&path, &key).unwrap();
        assert_eq!(
            db.draft(ORIGIN, CID).unwrap(),
            Some(("secret unfinished message".into(), Some(ID.into())))
        );
        assert!(db.draft("https://other.test:443", CID).unwrap().is_none());
        assert!(db.save_draft(ORIGIN, ID, "misdirected", Some(ID)).is_err());
        db.save_draft(ORIGIN, CID, "", None).unwrap();
        assert!(db.draft(ORIGIN, CID).unwrap().is_none());
        db.save_draft(ORIGIN, CID, "old recipient", None).unwrap();
        db.conn
            .execute(
                "UPDATE conversations SET peer_identity_key=?1 WHERE id=?2",
                params![[5_u8; 32], CID],
            )
            .unwrap();
        assert!(db.draft(ORIGIN, CID).unwrap().is_none());
        drop(db);
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn receipts_are_monotone_hidden_and_bound_to_exact_peer_and_message() {
        let db = VeilDb::open_memory(&[42; 32]).unwrap();
        seed(&db);
        db.insert_message(ID, CID, &[8; 32], "hello", true, Some(12), None)
            .unwrap();
        for (n, kind) in ["delivered", "read", "delivered"].into_iter().enumerate() {
            let text = format!("{RECEIPT_PREFIX}{kind}/{ID}");
            let ctrl = format!("ctrl-{n}");
            assert!(db
                .accept_direct_receipt(
                    &ctrl,
                    CID,
                    &[99; 32],
                    Some(15),
                    parse_receipt(&text).unwrap()
                )
                .is_err());
            db.accept_direct_receipt(&ctrl, CID, &SENDER, Some(15), parse_receipt(&text).unwrap())
                .unwrap();
            assert!(db.is_receipt(&ctrl).unwrap());
            let rows = db.get_messages(CID, 1).unwrap();
            assert_eq!(rows[0].id, ID);
            assert_eq!(
                rows[0].status,
                if n == 0 {
                    crate::models::MessageStatus::Delivered
                } else {
                    crate::models::MessageStatus::Read
                }
            );
        }
        assert_eq!(db.get_conversations().unwrap()[0].unread_count, 0);
        assert!(db.pending_receipts(ORIGIN).unwrap().is_empty());
        assert!(parse_receipt(&format!("{RECEIPT_PREFIX}read/{ID},{ID}")).is_none());
    }
    #[test]
    fn visible_reads_coalesce_and_page_boundaries_include_equal_timestamps() {
        let db = VeilDb::open_memory(&[43; 32]).unwrap();
        seed(&db);
        for n in 1..=237 {
            let id = format!("1cd0f210-51f4-4b0e-a928-{n:012}");
            db.insert_message(&id, CID, &SENDER, "hello", false, Some(17), None)
                .unwrap();
            db.queue_delivery(&id).unwrap();
        }
        let latest = db.get_messages(CID, 200).unwrap();
        let older = db.messages_before(CID, 200, &latest[0].id).unwrap();
        assert_eq!(older.len(), 37);
        assert_eq!(older[0].id, ID);
        db.queue_visible_reads("https://other.example:443", CID, &[ID.into()])
            .unwrap();
        assert!(db
            .pending_receipts(ORIGIN)
            .unwrap()
            .iter()
            .all(|(_, frame)| parse_receipt(frame).unwrap().level == 2));
        db.queue_visible_reads(ORIGIN, CID, &[ID.into()]).unwrap();
        let rows = db.pending_receipts(ORIGIN).unwrap();
        assert_eq!(rows[0].1, format!("{RECEIPT_PREFIX}read/{ID}"));
        assert_eq!(
            rows.iter()
                .map(|(_, frame)| parse_receipt(frame).unwrap().ids.len())
                .sum::<usize>(),
            237
        );
    }
}
