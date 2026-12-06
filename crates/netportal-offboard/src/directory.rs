//! The house directory's snapshot (house-infra `docs/DIRECTORY-CONTRACT.md`, v1), the only place
//! netportal learns who is active and in which groups: `GET <NETPORTAL_DIRECTORY_URL>/v1/snapshot`
//! with the consumer's bearer token. The minimal view is enough: per person `id` (the OIDC `sub`,
//! the registry's `person.sub`), `active` and `groups` (names, as in the login's `groups` claim).
//! Other fields are ignored.
//!
//! The contract's rules for consumers, kept here and nowhere else; a snapshot that breaks one is
//! an error and nobody acts on it:
//! - `schema` must be [`SCHEMA`];
//! - `complete` must be `true`;
//! - `generated_at` must be younger than the consumer's limit (`NETPORTAL_DIRECTORY_MAX_AGE_S`)
//!   and not later than now plus [`CLOCK_SKEW`];
//! - `people` must not be empty; every person needs a non-empty `id`, a boolean `active` and a
//!   `groups` list of names (a missing field would read as "inactive" or "in no group"); no `id`
//!   twice;
//! - redirects are not followed; any status but 200, a body that is not JSON or larger than
//!   [`MAX_BYTES`], a timeout fail the read. Messages never carry the token.
//!
//! The removal cap is the offboarding's ([`crate::offboarding::check_mass`]).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use netportal_core::config::{DirectorySettings, Policies, Secret};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The contract version this reader knows.
pub const SCHEMA: u64 = 1;
/// The offboarding's limit per request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// A larger answer is refused (the house's snapshot is a few KiB).
pub const MAX_BYTES: usize = 8 * 1024 * 1024;
/// How far `generated_at` may lie ahead of the local clock.
pub const CLOCK_SKEW: time::Duration = time::Duration::seconds(60);

/// Why the snapshot cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum DirectoryError {
    #[error("directory: {0}")]
    Http(String),
    #[error("directory: HTTP status {0}")]
    Status(u16),
    #[error("directory: {0}")]
    Format(String),
    #[error("directory: unknown schema {0}")]
    Schema(String),
    #[error("directory: the snapshot is not complete")]
    Incomplete,
    #[error("directory: the snapshot is {age} s old (limit {max} s)")]
    Stale { age: i64, max: u64 },
    #[error("directory: the snapshot lists nobody")]
    Empty,
    #[error("directory: {id} is listed twice")]
    Duplicate { id: String },
}

fn format(message: impl Into<String>) -> DirectoryError {
    DirectoryError::Format(message.into())
}

/// One person as netportal sees them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Person {
    /// the directory's `id`, equal to the OIDC `sub`
    pub id: String,
    pub active: bool,
    /// direct group names
    pub groups: BTreeSet<String>,
}

/// A usable snapshot: never empty, every id once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directory {
    people: BTreeMap<String, Person>,
    /// when the provider read behind it finished
    pub generated_at: OffsetDateTime,
}

/// Who may use Wi-Fi according to the directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Access {
    /// id -> policy name, for every active person whose groups give a policy
    pub allowed: BTreeMap<String, String>,
    /// the allowed people in one of `NETPORTAL_ADMIN_GROUPS`
    pub admins: BTreeSet<String>,
}

/// The fields of the body this reader uses (after `schema` and `complete` are checked).
#[derive(Deserialize)]
struct Body {
    generated_at: String,
    people: Vec<Person>,
}

impl Directory {
    /// A directory of these people; empty, an empty id or an id twice is refused.
    pub fn new(
        people: impl IntoIterator<Item = Person>,
        generated_at: OffsetDateTime,
    ) -> Result<Directory, DirectoryError> {
        let mut map = BTreeMap::new();
        for person in people {
            if person.id.trim().is_empty() {
                return Err(format("a person without an id"));
            }
            if map.contains_key(&person.id) {
                return Err(DirectoryError::Duplicate { id: person.id });
            }
            map.insert(person.id.clone(), person);
        }
        if map.is_empty() {
            return Err(DirectoryError::Empty);
        }
        Ok(Directory { people: map, generated_at })
    }

    /// A snapshot body, checked against the consumer rules at `now` with the limit `max_age`.
    pub fn parse(body: &[u8], now: OffsetDateTime, max_age: Duration) -> Result<Directory, DirectoryError> {
        let value: Value = serde_json::from_slice(body).map_err(|_| format("the answer is not JSON"))?;
        match value.get("schema") {
            Some(v) if v.as_u64() == Some(SCHEMA) => {}
            Some(v) => return Err(DirectoryError::Schema(v.to_string())),
            None => return Err(DirectoryError::Schema("(none)".into())),
        }
        if value.get("complete").and_then(Value::as_bool) != Some(true) {
            return Err(DirectoryError::Incomplete);
        }
        let body: Body = serde_json::from_value(value).map_err(|e| format(format!("not a snapshot: {e}")))?;
        let generated_at = OffsetDateTime::parse(&body.generated_at, &Rfc3339)
            .map_err(|_| format("generated_at is not an RFC 3339 time"))?;
        if generated_at > now + CLOCK_SKEW {
            return Err(format("generated_at lies in the future"));
        }
        let age = now - generated_at;
        if age > max_age {
            return Err(DirectoryError::Stale { age: age.whole_seconds(), max: max_age.as_secs() });
        }
        Directory::new(body.people, generated_at)
    }

    pub fn len(&self) -> usize {
        self.people.len()
    }

    /// Always false: an empty snapshot is refused.
    pub fn is_empty(&self) -> bool {
        self.people.is_empty()
    }

    /// The person with this id (active or not, in any group or none).
    pub fn get(&self, id: &str) -> Option<&Person> {
        self.people.get(id)
    }

    pub fn contains(&self, id: &str) -> bool {
        self.people.contains_key(id)
    }

    pub fn people(&self) -> impl Iterator<Item = &Person> {
        self.people.values()
    }

    /// Active people whose groups give a policy (`Policies::policy_for`: the first policy sharing
    /// a group, an admin outside every policy gets the first), and the admins among them.
    pub fn access(&self, policies: &Policies) -> Access {
        let mut access = Access::default();
        for person in self.people.values().filter(|p| p.active) {
            let groups: Vec<&str> = person.groups.iter().map(String::as_str).collect();
            if let Some(policy) = policies.policy_for(&groups) {
                access.allowed.insert(person.id.clone(), policy.to_string());
                if person.groups.iter().any(|g| policies.admin_groups.contains(g)) {
                    access.admins.insert(person.id.clone());
                }
            }
        }
        access
    }
}

/// The snapshot endpoint of one house directory.
pub struct DirectoryClient {
    http: reqwest::Client,
    url: String,
    token: Secret<String>,
    max_age: Duration,
}

impl DirectoryClient {
    /// The client for these settings; `timeout` per request.
    pub fn new(settings: &DirectorySettings, timeout: Duration) -> Result<DirectoryClient, DirectoryError> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout)
            // a redirect is an error, not something to follow with the token
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("netportal/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| DirectoryError::Http(format!("HTTP client: {e}")))?;
        Ok(DirectoryClient {
            http,
            url: format!("{}/v1/snapshot", settings.url.trim_end_matches('/')),
            token: settings.token.clone(),
            max_age: settings.max_age,
        })
    }

    /// The snapshot, checked at `now` as the module documentation says.
    pub async fn read(&self, now: OffsetDateTime) -> Result<Directory, DirectoryError> {
        let http = |e: reqwest::Error| DirectoryError::Http(e.without_url().to_string());
        let mut response = self
            .http
            .get(&self.url)
            .header(AUTHORIZATION, format!("Bearer {}", self.token.expose()))
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(http)?;
        let status = response.status();
        if status != reqwest::StatusCode::OK {
            return Err(DirectoryError::Status(status.as_u16()));
        }
        let json_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().to_ascii_lowercase().starts_with("application/json"));
        if !json_type {
            return Err(format("the answer is not application/json"));
        }
        if response.content_length().is_some_and(|n| n > MAX_BYTES as u64) {
            return Err(format("the answer is too large"));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(http)? {
            if body.len() + chunk.len() > MAX_BYTES {
                return Err(format("the answer is too large"));
            }
            body.extend_from_slice(&chunk);
        }
        Directory::parse(&body, now, self.max_age)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const MAX_AGE: Duration = Duration::from_secs(300);

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time")
    }

    fn at(offset_s: i64) -> String {
        (now() + time::Duration::seconds(offset_s)).format(&Rfc3339).expect("format")
    }

    fn snapshot(people: Value) -> Value {
        json!({"schema": 1, "generated_at": at(-10), "provider": "x", "complete": true,
               "groups": ["it-admins", "residents"], "people": people})
    }

    fn parse(body: &Value) -> Result<Directory, DirectoryError> {
        Directory::parse(body.to_string().as_bytes(), now(), MAX_AGE)
    }

    #[test]
    fn test_the_minimal_view_is_read() {
        let body = snapshot(json!([
            {"id": "a", "username": "anna", "active": true, "groups": ["residents", "it-admins"]},
            {"id": "x", "username": "xaver", "active": false, "groups": ["residents"], "matrix": {}, "derived": {}},
        ]));
        let dir = parse(&body).expect("directory");
        assert_eq!(dir.len(), 2);
        assert_eq!(dir.get("a").map(|p| p.groups.len()), Some(2));
        assert_eq!(dir.get("x").map(|p| p.active), Some(false));
        assert_eq!(dir.generated_at, now() - time::Duration::seconds(10));
    }

    #[test]
    fn test_the_consumer_rules() {
        let one = json!([{"id": "a", "active": true, "groups": ["residents"]}]);
        let with = |key: &str, value: Value| {
            let mut body = snapshot(one.clone());
            body[key] = value;
            body
        };
        let without = |key: &str| {
            let mut body = snapshot(one.clone());
            body.as_object_mut().expect("object").remove(key);
            body
        };
        assert!(matches!(parse(&with("schema", json!(2))), Err(DirectoryError::Schema(_))));
        assert!(matches!(parse(&with("schema", json!("1"))), Err(DirectoryError::Schema(_))));
        assert!(matches!(parse(&without("schema")), Err(DirectoryError::Schema(_))));
        assert!(matches!(parse(&with("complete", json!(false))), Err(DirectoryError::Incomplete)));
        assert!(matches!(parse(&with("complete", json!("true"))), Err(DirectoryError::Incomplete)));
        assert!(matches!(parse(&without("complete")), Err(DirectoryError::Incomplete)));
        // the age: within the limit, over it, or ahead of the clock
        assert!(parse(&with("generated_at", json!(at(-300)))).is_ok());
        assert!(matches!(
            parse(&with("generated_at", json!(at(-301)))),
            Err(DirectoryError::Stale { age: 301, max: 300 })
        ));
        assert!(parse(&with("generated_at", json!(at(60)))).is_ok());
        assert!(matches!(parse(&with("generated_at", json!(at(61)))), Err(DirectoryError::Format(_))));
        assert!(matches!(parse(&with("generated_at", json!("yesterday"))), Err(DirectoryError::Format(_))));
        // an empty list is an error, not "nobody has access"
        assert!(matches!(parse(&with("people", json!([]))), Err(DirectoryError::Empty)));
        assert!(matches!(parse(&without("people")), Err(DirectoryError::Format(_))));
        assert!(matches!(Directory::parse(b"<html>login</html>", now(), MAX_AGE), Err(DirectoryError::Format(_))));
    }

    #[test]
    fn test_a_person_must_be_whole() {
        // a missing field would read as "inactive" or "in no group" and offboard everyone
        for (bad, why) in [
            (json!({"active": true, "groups": []}), "no id"),
            (json!({"id": " ", "active": true, "groups": []}), "blank id"),
            (json!({"id": "a", "groups": []}), "no active"),
            (json!({"id": "a", "active": "yes", "groups": []}), "active as text"),
            (json!({"id": "a", "active": true}), "no groups"),
            (json!({"id": "a", "active": true, "groups": "residents"}), "groups as text"),
            (json!({"id": "a", "active": true, "groups": [{"name": "residents"}]}), "groups as objects"),
        ] {
            let body = snapshot(json!([{"id": "ok", "active": true, "groups": ["residents"]}, bad]));
            assert!(parse(&body).is_err(), "{why}");
        }
        let twice =
            snapshot(json!([{"id": "a", "active": true, "groups": []}, {"id": "a", "active": false, "groups": []}]));
        assert!(matches!(parse(&twice), Err(DirectoryError::Duplicate { .. })));
    }

    fn policies() -> Policies {
        Policies {
            list: netportal_core::config::parse_policies(
                "residents=30:residents,house-admins,it-admins; guests=50:former-residents",
            )
            .expect("policies"),
            admin_groups: BTreeSet::from(["it-admins".to_string()]),
        }
    }

    fn person(id: &str, active: bool, groups: &[&str]) -> Person {
        Person { id: id.into(), active, groups: groups.iter().map(|g| g.to_string()).collect() }
    }

    #[test]
    fn test_access_per_person() {
        let dir = Directory::new(
            [
                person("a", true, &["residents"]),
                person("f", true, &["former-residents"]),
                person("x", false, &["residents", "it-admins"]),
                person("v", true, &["vpn-users"]),
                person("i", true, &["it-admins"]),
            ],
            now(),
        )
        .expect("directory");
        let access = dir.access(&policies());
        let allowed: Vec<_> = access.allowed.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(allowed, [("a", "residents"), ("f", "guests"), ("i", "residents")]);
        assert_eq!(access.admins, BTreeSet::from(["i".to_string()]));
        assert!(dir.contains("x") && dir.contains("v") && !dir.contains("nobody"));
    }
}
