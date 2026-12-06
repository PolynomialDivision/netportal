//! Shared test pieces: an in-process fake house directory (`GET /v1/snapshot`, the contract's
//! minimal view, with failure modes), a recording fake Disconnector, and a fresh registry
//! database per test.

#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use netportal_core::Db;
use netportal_core::config::{DirectorySettings, Policies, Policy, Secret};
use netportal_core::registry::{self, RadiusSession};
use netportal_offboard::directory::DirectoryClient;
use netportal_offboard::disconnect::{DisconnectResult, Disconnector};
use serde_json::{Value, json};
use sqlx::{Connection, Executor, PgConnection};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

pub const TOKEN: &str = "reader-token-0123456789";
/// The consumers' limit in these tests.
pub const MAX_AGE: Duration = Duration::from_secs(300);

/// Changes the snapshot's JSON before it is sent.
pub type Tweak = Arc<dyn Fn(&mut Value) + Send + Sync>;

#[derive(Default)]
pub struct DirectoryState {
    pub people: Vec<Value>,
    pub fail: Option<u16>,
    pub delay: Option<Duration>,
    pub content_type: Option<&'static str>,
    pub raw: Option<String>,
    pub tweak: Option<Tweak>,
    /// whether the bearer token was right, per request
    pub requests: Vec<bool>,
}

pub struct FakeDirectory {
    /// the service's base URL, as `NETPORTAL_DIRECTORY_URL`
    pub url: String,
    pub state: Arc<Mutex<DirectoryState>>,
}

/// A person of the minimal view.
pub fn person(id: &str, active: bool, groups: &[&str]) -> Value {
    json!({"id": id, "username": id, "active": active, "groups": groups})
}

/// An RFC 3339 time `offset_s` from now.
pub fn now_plus(offset_s: i64) -> String {
    (OffsetDateTime::now_utc() + time::Duration::seconds(offset_s)).format(&Rfc3339).expect("format")
}

impl FakeDirectory {
    pub async fn start(people: Vec<Value>) -> FakeDirectory {
        let state = Arc::new(Mutex::new(DirectoryState { people, ..DirectoryState::default() }));
        let app = axum::Router::new()
            .route("/v1/snapshot", get(snapshot))
            .route("/redirect/v1/snapshot", get(|| async { (StatusCode::FOUND, [(header::LOCATION, "/login")]) }))
            .with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("address");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        FakeDirectory { url: format!("http://{addr}"), state }
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut DirectoryState) -> R) -> R {
        f(&mut self.state.lock().expect("state"))
    }

    pub fn settings(&self, url: &str, token: &str) -> DirectorySettings {
        DirectorySettings { url: url.to_string(), token: Secret::new(token.to_string()), max_age: MAX_AGE }
    }

    pub fn client(&self) -> DirectoryClient {
        self.client_with(TOKEN, Duration::from_secs(5))
    }

    pub fn client_with(&self, token: &str, timeout: Duration) -> DirectoryClient {
        DirectoryClient::new(&self.settings(&self.url, token), timeout).expect("client")
    }

    pub fn requests(&self) -> Vec<bool> {
        self.with(|s| s.requests.clone())
    }
}

async fn snapshot(State(state): State<Arc<Mutex<DirectoryState>>>, headers: HeaderMap) -> Response {
    let authorized =
        headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) == Some(&format!("Bearer {TOKEN}"));
    let (delay, answer) = {
        let mut st = state.lock().expect("state");
        st.requests.push(authorized);
        (st.delay, answer(&st, authorized))
    };
    if let Some(delay) = delay {
        tokio::time::sleep(delay).await;
    }
    answer
}

fn answer(st: &DirectoryState, authorized: bool) -> Response {
    if !authorized {
        return (StatusCode::UNAUTHORIZED, axum::Json(json!({"error": "unauthorized"}))).into_response();
    }
    if let Some(status) = st.fail {
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return (status, axum::Json(json!({"error": "failing on purpose"}))).into_response();
    }
    let content_type = st.content_type.unwrap_or("application/json");
    if let Some(raw) = &st.raw {
        return ([(header::CONTENT_TYPE, content_type)], raw.clone()).into_response();
    }
    let mut body = json!({"schema": 1, "generated_at": now_plus(-5), "provider": "fake", "complete": true,
                          "groups": [], "people": st.people});
    if let Some(tweak) = &st.tweak {
        tweak(&mut body);
    }
    ([(header::CONTENT_TYPE, content_type)], body.to_string()).into_response()
}

// --- Disconnect ------------------------------------------------------------------------------------

/// Records every session it is asked to disconnect and answers `result` (changeable).
pub struct FakeDisconnector {
    pub result: Mutex<DisconnectResult>,
    pub sent: Mutex<Vec<RadiusSession>>,
}

impl FakeDisconnector {
    pub fn new(result: DisconnectResult) -> FakeDisconnector {
        FakeDisconnector { result: Mutex::new(result), sent: Mutex::new(Vec::new()) }
    }

    /// Answer `result` from now on.
    pub fn answer(&self, result: DisconnectResult) {
        *self.result.lock().expect("result") = result;
    }

    pub fn sent(&self) -> Vec<RadiusSession> {
        self.sent.lock().expect("sent").clone()
    }

    /// Forget what was sent.
    pub fn clear(&self) {
        self.sent.lock().expect("sent").clear();
    }
}

impl Disconnector for FakeDisconnector {
    async fn disconnect(&self, session: &RadiusSession) -> DisconnectResult {
        self.sent.lock().expect("sent").push(session.clone());
        *self.result.lock().expect("result")
    }
}

// --- the registry ------------------------------------------------------------------------------------

pub fn policies() -> Policies {
    Policies {
        list: vec![
            Policy {
                name: "residents".into(),
                vlan: 30,
                groups: ["residents".to_string(), "it-admins".to_string()].into(),
            },
            Policy { name: "guests".into(), vlan: 50, groups: ["former-residents".to_string()].into() },
        ],
        admin_groups: ["it-admins".to_string()].into(),
    }
}

/// The registry tests' database URL, `None` (test skipped) without `NETPORTAL_TEST_DATABASE_URL`.
pub fn admin_url() -> Option<url::Url> {
    let url = std::env::var("NETPORTAL_TEST_DATABASE_URL").ok().filter(|u| !u.is_empty())?;
    url::Url::parse(&url).ok()
}

#[macro_export]
macro_rules! need_db {
    () => {
        match common::admin_url() {
            Some(url) => url,
            None => {
                eprintln!("skipped: NETPORTAL_TEST_DATABASE_URL is not set (eval \"$(tools/test-db.sh)\")");
                return;
            }
        }
    };
}

/// Schema set-up statements of concurrent tests (the grants) would collide.
static INIT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A fresh, initialised database `t_<random>` (never dropped: the container is throwaway).
pub struct Case {
    pub url: String,
    pub db: Db,
}

impl Case {
    pub async fn new(admin: &url::Url) -> Case {
        let name = format!("t_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let mut conn = PgConnection::connect(admin.as_str()).await.expect("connect as admin");
        conn.execute(sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name} TEMPLATE template0"))))
            .await
            .expect("database");
        let mut url = admin.clone();
        url.set_path(&format!("/{name}"));
        let url = url.to_string();
        let mut db = Db::connect(&url).await.expect("connect");
        {
            let _init = INIT.lock().await;
            registry::init(&mut db, &policies().list).await.expect("init");
        }
        Case { url, db }
    }

    pub async fn person(&mut self, sub: &str, admin: bool) {
        registry::upsert_person(&mut self.db, sub, sub, sub, admin).await.expect("person");
        registry::set_policy(&mut self.db, sub, "residents").await.expect("policy");
        self.db.commit().await.expect("commit");
    }

    /// A residents device of the person, with a RADIUS session when `nas_ip` is given.
    pub async fn device(&mut self, owner: &str, nas_ip: Option<&str>) -> Uuid {
        let id = registry::create_device(&mut self.db, owner, "phone", "apple", "residents").await.expect("device");
        if let Some(nas_ip) = nas_ip {
            sqlx::query(
                "INSERT INTO radius_session (device_id, nas_ip, calling_station, user_name)
                 VALUES ($1, $2::inet, 'AA-BB-CC-DD-EE-01', 'anonymous@example.org')",
            )
            .bind(id)
            .bind(nas_ip)
            .execute(self.db.tx().await.expect("tx"))
            .await
            .expect("session");
        }
        self.db.commit().await.expect("commit");
        id
    }

    pub async fn offboarded(&mut self, sub: &str) -> bool {
        let state = registry::person_state(&mut self.db, sub).await.expect("state");
        self.db.commit().await.expect("commit");
        state.is_none()
    }

    pub async fn is_admin(&mut self, sub: &str) -> Option<bool> {
        let state = registry::person_state(&mut self.db, sub).await.expect("state");
        self.db.commit().await.expect("commit");
        state.map(|s| s.is_admin)
    }

    pub async fn revoked(&mut self, device: Uuid) -> bool {
        let row = registry::device(&mut self.db, device, None).await.expect("device").expect("found");
        self.db.commit().await.expect("commit");
        row.revoked_at.is_some()
    }

    pub async fn device_policy(&mut self, device: Uuid) -> String {
        let row = registry::device(&mut self.db, device, None).await.expect("device").expect("found");
        self.db.commit().await.expect("commit");
        row.policy
    }

    /// (actor, action) of the device's audit rows, oldest first.
    pub async fn audit(&mut self, device: Uuid) -> Vec<(String, String)> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT actor, action FROM audit WHERE device_id = $1 ORDER BY id")
                .bind(device)
                .fetch_all(self.db.tx().await.expect("tx"))
                .await
                .expect("audit");
        self.db.commit().await.expect("commit");
        rows
    }

    pub async fn count(&mut self, sql: &str) -> i64 {
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string()))
            .fetch_one(self.db.tx().await.expect("tx"))
            .await
            .expect(sql);
        self.db.commit().await.expect("commit");
        n
    }

    pub async fn job(&mut self) -> Option<registry::JobStatus> {
        let jobs = registry::job_status(&mut self.db).await.expect("jobs");
        self.db.commit().await.expect("commit");
        jobs.into_iter().find(|j| j.name == "offboarding")
    }
}
