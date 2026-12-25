//! Opt-in Windows test against a real, disposable Veil Node (no WebView).
//! Set VEIL_TEST_NODE to http://127.0.0.1:<port> with registration enabled.
//! cargo test -p veil-desktop --lib live_direct::two_accounts -- --ignored --nocapture
//! Each run registers two accounts. No desktop seed or profile is reused.
use super::*;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use tauri::Listener;

// tauri-build links this only to binary targets. The lib test now creates
// a real Wry runtime, which also needs Common Controls v6 at process startup.
#[cfg(target_env = "msvc")]
#[link(name = "resource", kind = "static", modifiers = "-bundle")]
extern "C" {}

const REPLY: &str = "VEIL_TEST_REPLY ";
const TEXTS: [&str; 6] = [
    "A-01 Привет, ёж 🦔",
    "B-01 Ответ получен ✅",
    "A-02 Первая строка\nВторая строка",
    "B-02 Всё на месте",
    "A-03 Пока ты вне сети",
    "B-03 Снова здесь!",
];

fn origin() -> String {
    let url = std::env::var("VEIL_TEST_NODE").expect("set VEIL_TEST_NODE for the disposable Node");
    let port = url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|s| s.parse::<u16>().ok())
        .expect("expected a loopback test Node");
    assert_ne!(port, 0);
    format!("http://127.0.0.1:{port}")
}

// Use different processes for the two Tauri runtimes and terminate them
// between cold starts. Only anonymous pipes carry the disposable seeds.
struct Peer {
    child: Child,
    input: ChildStdin,
    output: mpsc::Receiver<String>,
}
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl Peer {
    fn start(dir: &tempfile::TempDir, seed: &str) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "live_direct::desktop_peer",
                "--nocapture",
            ])
            .env("VEIL_TEST_VAULT", dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let out = child.stdout.take().unwrap();
        let (tx, output) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if let Some((_, reply)) = line.split_once(REPLY) {
                    if tx.send(reply.to_string()).is_err() {
                        break;
                    }
                }
            }
        });
        writeln!(input, "{seed}").unwrap();
        Self {
            child,
            input,
            output,
        }
    }

    fn call(&mut self, command: Value) -> Value {
        writeln!(self.input, "{command}").unwrap();
        let name = &command[0];
        let line = self
            .output
            .recv_timeout(Duration::from_secs(60))
            .unwrap_or_else(|e| panic!("desktop command {name}: {e}"));
        let result: Result<Value, String> = serde_json::from_str(&line).unwrap();
        result.unwrap_or_else(|error| panic!("desktop command {name}: {error}"))
    }

    fn history(&mut self, dm: &str, count: usize, side: usize, cached: bool) -> Vec<String> {
        let op = if cached { "cached" } else { "history" };
        let result = self.call(json!([op, dm, count]));
        let rows = result.as_array().unwrap();
        assert_eq!(rows.len(), count);
        let mut ids = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            assert_eq!(row["text"], TEXTS[i]);
            assert_eq!(row["isOwn"], i % 2 == side);
            assert_eq!(row["conversationId"], dm);
            assert!(row["timestamp"].as_i64().unwrap() > 0);
            for flag in ["pending", "failed", "deliveryUnknown"] {
                assert_eq!(row[flag], false, "{flag} on row {i}");
            }
            let id = row["id"].as_str().unwrap().to_owned();
            assert!(!ids.contains(&id));
            ids.push(id);
        }
        ids
    }

    fn check_event(&mut self, dm: &str, ids: &[String], outgoing: bool) {
        let event = self.call(json!(["event"]));
        assert_eq!(event["ack"], outgoing);
        assert_eq!(event["payload"]["messageId"], ids.last().unwrap().as_str());
        if !outgoing {
            assert_eq!(event["payload"]["conversationId"], dm);
            assert_eq!(event["payload"]["text"], TEXTS[ids.len() - 1]);
        }
    }
}

#[test]
#[ignore = "registers two real accounts on a disposable Veil Node"]
fn two_accounts() {
    let _ = origin();
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let seed_a = Zeroizing::new(generate_mnemonic());
    let seed_b = Zeroizing::new(generate_mnemonic());
    let mut a = Peer::start(&dir_a, &seed_a);
    let account_a = a.call(json!(["connect"]));
    let mut b = Peer::start(&dir_b, &seed_b);
    let account_b = b.call(json!(["connect"]));
    assert_ne!(account_a["id"], account_b["id"]);
    assert_ne!(account_a["key"], account_b["key"]);
    eprintln!("Two distinct accounts authenticated and published prekeys");
    let conversation = a.call(json!(["create", account_b]));
    let dm = conversation.as_str().unwrap();
    eprintln!("Exact lookup and Direct creation passed");
    // The Windows composer sends a typing hint before the first SendMessage.
    // At this point the recipient may not have a local directory row yet.
    a.call(json!(["typing", dm]));
    let mut ids = Vec::new();
    for i in 0..4 {
        let sender = if i % 2 == 0 { &mut a } else { &mut b };
        sender.call(json!(["send", dm, i]));
        ids = a.history(dm, i + 1, 0, false);
        assert_eq!(b.history(dm, i + 1, 1, false), ids);
        a.check_event(dm, &ids, i % 2 == 0);
        b.check_event(dm, &ids, i % 2 == 1);
        eprintln!(
            "Message {} delivered, identical ID and payload on both sides",
            i + 1
        );
    }
    drop(b);
    a.call(json!(["send", dm, 4]));
    let five = a.history(dm, 5, 0, false);
    a.check_event(dm, &five, true);
    assert_eq!(&five[..4], ids);
    let mut b = Peer::start(&dir_b, &seed_b);
    assert_eq!(b.history(dm, 4, 1, true), ids);
    assert_eq!(b.call(json!(["connect"])), account_b);
    assert_eq!(b.history(dm, 5, 1, false), five);
    eprintln!("Cold offline history and catch-up passed");
    b.call(json!(["send", dm, 5]));
    let six = a.history(dm, 6, 0, false);
    assert_eq!(&six[..5], five);
    assert_eq!(b.history(dm, 6, 1, false), six);
    a.check_event(dm, &six, false);
    b.check_event(dm, &six, true);
    drop(a);
    let mut a = Peer::start(&dir_a, &seed_a);
    assert_eq!(a.history(dm, 6, 0, true), six);
    assert_eq!(a.call(json!(["connect"])), account_a);
    assert_eq!(a.history(dm, 6, 0, false), six);
    eprintln!("Reply after restart and all six rows after sender restart passed");
}

#[test]
#[ignore = "child of two_accounts"]
fn desktop_peer() {
    let Some(dir) = std::env::var_os("VEIL_TEST_VAULT") else {
        return;
    };
    let url = origin();
    let mut stdin = std::io::stdin().lock();
    let mut seed = Zeroizing::new(String::new());
    stdin.read_line(&mut seed).unwrap();
    let state = e2ee_rest_tests::test_app_state(dir.into(), false);
    let key = initialize_client(&state, seed.trim_end()).expect("initialize test vault");
    drop(seed);
    let app = tauri::Builder::default()
        .any_thread()
        .plugin(tauri_plugin_notification::init())
        .manage(state)
        .build(tauri::generate_context!())
        .unwrap();
    let handle = app.handle();
    // Listen through Tauri too: a row alone cannot prove that the open chat
    // received its notification or that the composer can reconcile the ACK.
    let (tx, events) = mpsc::channel();
    for (name, ack) in [("veil://message", false), ("veil://message-ack", true)] {
        let tx = tx.clone();
        handle.listen(name, move |event| {
            let _ = tx.send((ack, event.payload().to_owned()));
        });
    }
    let mut scope: Option<AuthenticatedSessionScope> = None;
    for line in stdin.lines() {
        let cmd: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let result = (|| -> Result<Value, String> {
            let state = handle.state::<AppState>();
            let op = cmd[0].as_str().unwrap();
            let dm = || cmd[1].as_str().unwrap().to_owned();
            if op == "cached" {
                return get_cached_messages(state, url.clone(), dm(), None).map(Value::Array);
            }
            if op == "connect" {
                let ws = format!("{}/v3/events", url.replacen("http", "ws", 1));
                let session =
                    connect_to_server_blocking(state.clone(), handle.clone(), ws, url.clone(), 1)?;
                if !get_conversation_crypto_diagnostics(state.clone())?.is_empty() {
                    return Err("unavailable conversation during sync".into());
                }
                upload_prekeys(state.clone(), url.clone())?;
                confirm_authenticated_session_scope(
                    state,
                    session.user_id.clone(),
                    session.canonical_server_origin.clone(),
                    session.binding_generation.clone(),
                )?;
                let account = json!({"id":session.user_id,"key":key});
                scope = Some(session);
                return Ok(account);
            }
            let session = scope.as_ref().unwrap();
            match op {
                "event" => {
                    let (ack, body) = events
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|e| format!("missing Tauri message or ACK: {e}"))?;
                    let payload: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
                    if payload["serverScopeOrigin"] != session.canonical_server_origin
                        || payload["serverBindingGeneration"] != session.binding_generation
                    {
                        return Err("message event for a stale session".into());
                    }
                    Ok(json!({"ack":ack, "payload":payload}))
                }
                "create" => {
                    let peer = &cmd[1];
                    let expected = peer["key"].as_str().unwrap();
                    let username = format!("user_{}", &expected[..8]);
                    let found = search_user(state.clone(), url.clone(), username)?;
                    if found["user_id"] != peer["id"] || found["identity_key"] != expected {
                        return Err("search result differs from the designated test peer".into());
                    }
                    create_dm(
                        state,
                        handle.clone(),
                        url.clone(),
                        session.user_id.clone(),
                        peer["id"].as_str().unwrap().to_owned(),
                        Some(expected.into()),
                    )
                    .map(Value::String)
                }
                "typing" => {
                    send_typing(
                        state,
                        dm(),
                        true,
                        session.canonical_server_origin.clone(),
                        session.binding_generation.clone(),
                    )?;
                    Ok(Value::Null)
                }
                "send" => {
                    let index = cmd[2].as_u64().unwrap() as usize;
                    let result = send_message(
                        state,
                        dm(),
                        TEXTS[index].into(),
                        None,
                        session.canonical_server_origin.clone(),
                        session.binding_generation.clone(),
                    )?;
                    match result {
                        MessageSendAcceptance::DurableDirect { .. } => Ok(Value::Null),
                        _ => Err("expected durable Direct send".into()),
                    }
                }
                "history" => {
                    let count = cmd[2].as_u64().unwrap() as usize;
                    let start = Instant::now();
                    loop {
                        let found = get_conversations(state.clone())?
                            .iter()
                            .any(|row| row["id"] == cmd[1]);
                        let rows = if found {
                            get_messages(state.clone(), dm(), None, None)?
                        } else {
                            vec![]
                        };
                        if rows.len() >= count && rows.iter().all(|row| row["pending"] == false) {
                            return Ok(Value::Array(rows));
                        }
                        if start.elapsed() >= Duration::from_secs(18) {
                            return Err(format!("expected {count} settled rows, found {} rows, Direct present={found}", rows.len()));
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
                _ => Err("invalid peer command".into()),
            }
        })();
        println!("{REPLY}{}", serde_json::to_string(&result).unwrap());
    }
}
