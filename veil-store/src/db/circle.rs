//! Encrypted read markers for a Circle. No reader identity comes from the
//! body. The Sender Key verifier supplies the authenticated account key.
use super::*;
use rusqlite::params;

pub const READ_PREFIX: &str = "\u{1e}veil.circle.read.1/";
pub fn parse_reads(body: &str) -> Option<Vec<&str>> {
    let body = body.strip_prefix(READ_PREFIX)?;
    if body.len() > 48 * 37 {
        return None;
    }
    let ids: Vec<_> = body.split(',').collect();
    if ids.len() > 48
        || ids
            .iter()
            .any(|id| validate_canonical_uuid("Circle read", id).is_err())
        || ids.iter().collect::<HashSet<_>>().len() != ids.len()
    {
        return None;
    }
    Some(ids)
}
fn error(e: rusqlite::Error) -> String {
    format!("Circle storage: {e}")
}

#[test]
fn circle_markers_are_canonical_and_bounded() {
    let ids: Vec<_> = (0..49)
        .map(|i| format!("10000000-2222-4000-8000-{i:012}"))
        .collect();
    assert!(parse_reads(&ids[0]).is_none());
    assert!(parse_reads(READ_PREFIX).is_none());
    assert!(parse_reads(&format!("{READ_PREFIX}{0},{0}", ids[0])).is_none());
    assert!(parse_reads(&format!("{READ_PREFIX}{}", ids.join(","))).is_none());
    assert_eq!(
        parse_reads(&format!("{READ_PREFIX}{}", ids[..48].join(",")))
            .unwrap()
            .len(),
        48
    );
}

#[test]
fn reader_is_unique_scoped_and_does_not_change_unread() {
    let db = VeilDb::open_memory(&[71; 32]).unwrap();
    let id = |n| format!("10000000-2222-4000-8000-{n:012}");
    let chat = id(1);
    let message = id(2);
    for channel in [&chat, &id(3)] {
        db.conn.execute("INSERT INTO conversations(id,server_origin,conv_type) VALUES (?1,'https://node.test:443',1)",params![channel]).unwrap();
    }
    db.insert_message(&message, &chat, &[1; 32], "hello", true, Some(1), None)
        .unwrap();
    let readers = || {
        db.circle_readers(&chat, std::slice::from_ref(&message))
            .unwrap()
    };
    db.record_circle_reads(&id(4), &id(3), &[2; 32], Some(2), false, &[&message])
        .unwrap();
    db.record_circle_reads(&id(5), &chat, &[1; 32], Some(3), false, &[&message])
        .unwrap();
    assert!(readers().is_empty());
    for n in 6..=7 {
        db.record_circle_reads(&id(n), &chat, &[2; 32], Some(n), false, &[&message])
            .unwrap();
    }
    assert_eq!(readers(), vec![(message.clone(), vec![2; 32])]);
    assert!(db
        .get_conversations()
        .unwrap()
        .iter()
        .all(|c| c.unread_count == 0));
    assert_eq!(db.get_messages(&chat, 20).unwrap().len(), 1);
    db.conn
        .execute("DELETE FROM messages WHERE id=?1", params![message])
        .unwrap();
    assert!(readers().is_empty());
}

impl VeilDb {
    pub fn is_circle(&self, id: &str) -> Result<bool, String> {
        self.conn.query_row("SELECT EXISTS(SELECT 1 FROM conversations WHERE id=?1 AND conv_type=1 AND server_origin IS NOT NULL)",[id],|r|r.get(0)).map_err(error)
    }
    // Both the incoming receive savepoint and the outgoing pending row own
    // their marker. A failed outbound marker can be replaced on next visibility.
    pub fn record_circle_reads(
        &self,
        marker: &str,
        chat: &str,
        key: &[u8; 32],
        timestamp: Option<i64>,
        own: bool,
        ids: &[&str],
    ) -> Result<(), String> {
        if ids.is_empty() || ids.len() > 48 || !self.is_circle(chat)? {
            return Err("Invalid Circle read scope".into());
        }
        self.conn.execute("INSERT INTO messages(id,conversation_id,sender_key,plaintext,msg_type,is_outgoing,status,server_timestamp)
    VALUES(?1,?2,?3,'',6,?4,?5,?6)",params![marker,chat,key,own,if own{0}else{2},timestamp]).map_err(error)?;
        for id in ids {
            self.conn
                .execute(
                    "INSERT INTO circle_reads_v1(message_id,reader,marker)
     SELECT m.id,?3,?4 FROM messages m WHERE m.id=?1 AND m.conversation_id=?2 AND m.sender_key<>?3
     AND m.msg_type<>6 AND m.status IN (1,2,3) AND m.plaintext IS NOT NULL
     AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now'))
     ON CONFLICT(message_id,reader) DO UPDATE SET marker=excluded.marker",
                    params![id, chat, key, marker],
                )
                .map_err(error)?;
        }
        Ok(())
    }
    pub fn circle_visible(
        &self,
        chat: &str,
        key: &[u8; 32],
        ids: &[String],
    ) -> Result<Vec<String>, String> {
        if ids.len() > 200 || !self.is_circle(chat)? {
            return Err("Invalid visible Circle selection".into());
        }
        let mut out = Vec::new();
        for id in ids {
            validate_canonical_uuid("Circle message", id)?;
            let visible:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM messages m WHERE m.conversation_id=?1 AND m.id=?2
        AND m.sender_key<>?3 AND m.msg_type<>6 AND m.status IN (1,2,3) AND m.is_outgoing=0
        AND m.plaintext IS NOT NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now'))
        AND NOT EXISTS(SELECT 1 FROM circle_reads_v1 r JOIN messages ctrl ON ctrl.id=r.marker
          WHERE r.message_id=m.id AND r.reader=?3 AND ctrl.status IN (0,1,2,3)))",
      params![chat,id,key],|r|r.get(0)).map_err(error)?;
            if visible && !out.contains(id) {
                out.push(id.clone())
            }
        }
        Ok(out)
    }
    pub fn circle_readers(
        &self,
        chat: &str,
        ids: &[String],
    ) -> Result<Vec<(String, Vec<u8>)>, String> {
        if ids.len() > 200 || !self.is_circle(chat)? {
            return Err("Invalid Circle selection".into());
        }
        let mut stmt=self.conn.prepare("SELECT r.reader FROM circle_reads_v1 r JOIN messages m ON m.id=r.message_id
     JOIN messages ctrl ON ctrl.id=r.marker AND ctrl.conversation_id=m.conversation_id
     WHERE m.id=?1 AND m.conversation_id=?2 AND m.is_outgoing=1 AND ctrl.is_outgoing=0 AND ctrl.msg_type=6
     AND m.msg_type<>6 AND m.plaintext IS NOT NULL AND (m.expires_at IS NULL OR datetime(m.expires_at)>datetime('now')) LIMIT 1024").map_err(error)?;
        let mut out = Vec::new();
        for id in ids {
            let rows = stmt
                .query_map(params![id, chat], |r| r.get(0))
                .map_err(error)?;
            for row in rows {
                out.push((id.clone(), row.map_err(error)?))
            }
        }
        Ok(out)
    }
}
