//! The snapshot client against an in-process fake house directory: the request, the transport
//! rules and the contract's rules end to end. A failed read must never yield a directory (the
//! body rules one by one: `directory.rs`'s unit tests). The contract's shared test vectors
//! (`fixtures/directory-contract/`) are read as every consumer must read them.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::{FakeDirectory, TOKEN, now_plus, person};
use netportal_offboard::directory::{Directory, DirectoryClient, DirectoryError, MAX_BYTES};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

async fn read_err(dir: &FakeDirectory) -> DirectoryError {
    match dir.client().read(now()).await {
        Ok(d) => panic!("read {} people, expected an error", d.len()),
        Err(e) => {
            assert!(!e.to_string().contains(TOKEN), "the token in {e}");
            e
        }
    }
}

fn tweak(dir: &FakeDirectory, f: impl Fn(&mut Value) + Send + Sync + 'static) {
    dir.with(|s| s.tweak = Some(Arc::new(f)));
}

#[tokio::test]
async fn test_the_snapshot_is_read_with_the_token() {
    let dir = FakeDirectory::start(vec![
        person("a", true, &["residents", "it-admins"]),
        person("x", false, &["residents"]),
        person("n", true, &[]),
    ])
    .await;
    let d = dir.client().read(now()).await.expect("directory");
    let people: Vec<_> = d.people().map(|p| (p.id.as_str(), p.active, p.groups.len())).collect();
    assert_eq!(people, [("a", true, 2), ("n", true, 0), ("x", false, 1)]);
    assert_eq!(dir.requests(), [true]);
    // a base URL with a trailing slash reads the same path
    let client =
        DirectoryClient::new(&dir.settings(&format!("{}/", dir.url), TOKEN), Duration::from_secs(5)).expect("client");
    assert_eq!(client.read(now()).await.expect("directory").len(), 3);
}

#[tokio::test]
async fn test_refused_snapshots_fail_the_read() {
    let dir = FakeDirectory::start(vec![person("a", true, &["residents"])]).await;
    tweak(&dir, |b| b["schema"] = json!(2));
    assert!(matches!(read_err(&dir).await, DirectoryError::Schema(_)));
    tweak(&dir, |b| b["complete"] = json!(false));
    assert!(matches!(read_err(&dir).await, DirectoryError::Incomplete));
    tweak(&dir, |b| b["generated_at"] = json!(now_plus(-301)));
    assert!(matches!(read_err(&dir).await, DirectoryError::Stale { .. }));
    tweak(&dir, |b| b["people"] = json!([]));
    assert!(matches!(read_err(&dir).await, DirectoryError::Empty));
    tweak(&dir, |b| {
        if let Some(p) = b["people"][0].as_object_mut() {
            p.remove("groups");
        }
    });
    assert!(matches!(read_err(&dir).await, DirectoryError::Format(_)));
}

#[tokio::test]
async fn test_http_failures_fail_the_read() {
    let dir = FakeDirectory::start(vec![person("a", true, &["residents"])]).await;
    // the service has no complete snapshot yet
    dir.with(|s| s.fail = Some(503));
    assert!(matches!(read_err(&dir).await, DirectoryError::Status(503)));
    dir.with(|s| s.fail = None);
    // a wrong token
    let e = dir.client_with("not-the-token", Duration::from_secs(5)).read(now()).await.expect_err("error");
    assert!(matches!(e, DirectoryError::Status(401)), "{e}");
    assert!(!e.to_string().contains("not-the-token"));
    // not JSON, or not declared as JSON
    dir.with(|s| s.raw = Some("<html>login</html>".into()));
    assert!(matches!(read_err(&dir).await, DirectoryError::Format(_)));
    dir.with(|s| {
        s.raw = None;
        s.content_type = Some("text/html");
    });
    assert!(matches!(read_err(&dir).await, DirectoryError::Format(_)));
    dir.with(|s| {
        s.content_type = None;
        s.raw = Some(format!("{{\"x\": \"{}\"}}", "a".repeat(MAX_BYTES)));
    });
    assert!(matches!(read_err(&dir).await, DirectoryError::Format(_)));
}

#[tokio::test]
async fn test_a_redirect_is_not_followed() {
    let dir = FakeDirectory::start(vec![person("a", true, &["residents"])]).await;
    let client = DirectoryClient::new(&dir.settings(&format!("{}/redirect", dir.url), TOKEN), Duration::from_secs(5))
        .expect("client");
    assert!(matches!(client.read(now()).await, Err(DirectoryError::Status(302))));
}

#[tokio::test]
async fn test_unreachable_or_slow_fails_the_read() {
    let dir = FakeDirectory::start(vec![person("a", true, &["residents"])]).await;
    let client =
        DirectoryClient::new(&dir.settings("http://127.0.0.1:9", TOKEN), Duration::from_secs(5)).expect("client");
    assert!(matches!(client.read(now()).await, Err(DirectoryError::Http(_))));
    dir.with(|s| s.delay = Some(Duration::from_secs(3)));
    let e = dir.client_with(TOKEN, Duration::from_millis(300)).read(now()).await.expect_err("error");
    assert!(matches!(e, DirectoryError::Http(_)), "{e}");
}

#[test]
fn test_the_contracts_shared_vectors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/directory-contract");
    let clock = OffsetDateTime::parse("2026-12-06T12:01:00Z", &Rfc3339).expect("clock");
    let parse = |name: &str| {
        let body = std::fs::read(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        Directory::parse(&body, clock, Duration::from_secs(300))
    };
    // accepted: both views of one snapshot, which read the same here
    let full = parse("full.json").expect("full.json");
    assert_eq!(full, parse("minimal.json").expect("minimal.json"));
    assert_eq!(full.people().map(|p| p.active).collect::<Vec<_>>(), [true, false, true, true]);
    // refused, each for its reason
    assert!(matches!(parse("stale.json"), Err(DirectoryError::Stale { .. })));
    assert!(matches!(parse("unknown-schema.json"), Err(DirectoryError::Schema(_))));
    assert!(matches!(parse("incomplete.json"), Err(DirectoryError::Incomplete)));
    assert!(matches!(parse("empty-people.json"), Err(DirectoryError::Empty)));
    assert!(matches!(parse("from-the-future.json"), Err(DirectoryError::Format(_))));
    assert!(matches!(parse("duplicate-id.json"), Err(DirectoryError::Duplicate { .. })));
    // a vector added to the copy needs its line above
    let files = std::fs::read_dir(&dir).expect("fixtures").filter_map(Result::ok);
    assert_eq!(files.filter(|f| f.path().extension().is_some_and(|x| x == "json")).count(), 8);
}
