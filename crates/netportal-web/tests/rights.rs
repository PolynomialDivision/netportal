//! Admin rights checked against the house directory's snapshot (owner's review 2026-10-29):
//! every route that uses them (the route table's `Gate::Admin` and `Gate::AdminWidens`, walked
//! here, so a new route cannot be added without being checked) refuses a login whose right the
//! snapshot no longer confirms, clears the registry's flag and ends the person's sessions; a
//! snapshot counts 30 s; the directory unreachable refuses admin requests (503) and leaves
//! resident pages alone. The fake provider plays the directory; `Portal::poll` is one round of
//! the background poll (a login runs one).

mod common;

use axum::http::StatusCode;
use common::{Browser, Portal, admin, fresh_mac, newest_device, register_home, resident};
use netportal_core::registry;
use netportal_web::web::{Gate, routes};
use uuid::Uuid;

async fn is_admin(portal: &Portal, sub: &str) -> bool {
    let mut db = portal.db().await;
    registry::person_state(&mut db, sub).await.expect("state").is_some_and(|s| s.is_admin)
}

/// Another resident's new device: a Wi-Fi device, or (for the home routes) a home device.
async fn someones_device(portal: &Portal, home: bool) -> Uuid {
    let owner = resident("own");
    let mut b = portal.browser().logged_in(&owner).await;
    if home {
        let (r, id) = register_home(&mut b, "theirs", "cast", "").await;
        assert_eq!(r.status, StatusCode::FOUND, "{}", r.text());
        return id.expect("the home device's id");
    }
    b.enrol("apple", "theirs").await;
    newest_device(portal, &owner.sub).await
}

/// The route called the way a browser or a script would: GET, or (a POST-only route) the form
/// with the session's CSRF token and every field one of the forms has (the share's grantee is
/// the caller, a person with a policy; the claim's MAC a fresh one).
async fn call(b: &mut Browser<'_>, path: &str, me: &str) -> common::Resp {
    let r = b.get(path).await;
    if r.status != StatusCode::METHOD_NOT_ALLOWED {
        return r;
    }
    let csrf = b.csrf().await;
    let mac = fresh_mac();
    b.post(
        path,
        &[("csrf", &csrf), ("name", "renamed by the walk"), ("grantee", me), ("visibility", "house"), ("mac", &mac)],
    )
    .await
}

#[tokio::test]
async fn test_every_admin_route_checks_the_right_with_the_directory() {
    let admin_url = need_db!();
    let portal = Portal::new(&admin_url).await;
    let gated: Vec<&str> =
        routes().into_iter().filter(|(_, g)| matches!(g, Gate::Admin | Gate::AdminWidens)).map(|(p, _)| p).collect();
    // the table names them all (a new admin route must be added there to be served at all)
    for path in [
        "/admin",
        "/admin/aps",
        "/admin/incidents",
        "/admin/devices/{id}",
        "/api/admin/devices",
        "/api/admin/overview",
        "/api/admin/aps",
        "/api/admin/incidents",
        "/api/admin/auth",
        "/api/admin/devices/{id}/raw",
        "/wifi/devices/{id}",
        "/wifi/devices/{id}/rename",
        "/wifi/devices/{id}/revoke",
        "/api/devices/{id}",
        "/api/devices/{id}/history",
        "/admin/home",
        "/api/admin/home/devices",
        "/home/devices/{id}",
        "/home/devices/{id}/claim",
        "/home/devices/{id}/rotate-key",
        "/home/devices/{id}/share",
        "/home/devices/{id}/unshare",
        "/home/devices/{id}/visibility",
        "/home/devices/{id}/rename",
        "/home/devices/{id}/remove",
        "/api/home/devices/{id}",
    ] {
        assert!(gated.contains(&path), "{path} is not admin-gated");
    }
    assert_eq!(gated.len(), 26, "{gated:?}");
    for path in gated {
        let home = path.contains("/home/devices/");
        // the directory confirms: the route serves the admin (another person's device for {id})
        let device = someones_device(&portal, home).await;
        let url = path.replace("{id}", &device.to_string());
        let person = admin("ok");
        let mut b = portal.browser().logged_in(&person).await;
        let r = call(&mut b, &url, &person.sub).await;
        assert!(r.status == StatusCode::OK || r.status == StatusCode::FOUND, "{path}: {} {}", r.status, r.text());
        // the directory says no (out of the admin group since the login): refused, the flag cleared,
        // the sessions ended, nothing changed; also when the script calls the API directly
        let device = someones_device(&portal, home).await;
        let url = path.replace("{id}", &device.to_string());
        let person = admin("no");
        let mut b = portal.browser().logged_in(&person).await;
        assert!(is_admin(&portal, &person.sub).await, "{path}: the login's groups gave the flag");
        portal.idp.set_groups(&person.sub, &["residents"]);
        portal.poll().await;
        let r = call(&mut b, &url, &person.sub).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}: {}", r.text());
        if url.starts_with("/api/") {
            assert_eq!(r.error().as_deref(), Some("forbidden"), "{path}");
        } else {
            assert!(r.is_page(), "{path}");
        }
        assert!(!is_admin(&portal, &person.sub).await, "{path}: the registry's flag is cleared");
        assert!(b.get("/").await.to_login(), "{path}: the sessions ended");
        let mut db = portal.db().await;
        let row = registry::device(&mut db, device, None).await.expect("device").expect("row");
        assert!(row.revoked_at.is_none() && row.name == "theirs", "{path}: nothing changed");
    }
}

#[tokio::test]
async fn test_a_right_taken_away_in_the_directory_ends_within_30_seconds() {
    let admin_url = need_db!();
    let portal = Portal::new(&admin_url).await;
    let person = admin("gone");
    let mut b = portal.browser().logged_in(&person).await;
    assert_eq!(b.get("/admin").await.status, StatusCode::OK);
    let reads = portal.idp.directory_reads();
    portal.idp.set_groups(&person.sub, &["residents"]);
    // the snapshot counts for 30 s (the documented window; no read per request)
    portal.clock.advance(20);
    assert_eq!(b.get("/admin").await.status, StatusCode::OK);
    assert_eq!(b.get("/api/admin/devices").await.status, StatusCode::OK);
    assert_eq!(portal.idp.directory_reads(), reads);
    // then the request reads it (the poll would have, too)
    portal.clock.advance(11);
    let r = b.get("/api/admin/overview").await;
    assert_eq!((r.status, r.error().as_deref()), (StatusCode::FORBIDDEN, Some("forbidden")));
    assert_eq!(portal.idp.directory_reads(), reads + 1);
    assert!(!is_admin(&portal, &person.sub).await);
    assert!(b.get("/admin").await.to_login());
    // the next login gets the provider's groups: a resident's session, nothing to ask
    let mut person = person;
    person.groups = vec!["residents".into()];
    b.login(&person).await;
    let reads = portal.idp.directory_reads();
    assert!(!is_admin(&portal, &person.sub).await);
    assert_eq!(b.get("/admin").await.status, StatusCode::FORBIDDEN);
    assert_eq!(b.get("/").await.status, StatusCode::OK);
    assert_eq!(portal.idp.directory_reads(), reads);
}

#[tokio::test]
async fn test_a_deactivated_admin_loses_the_right_a_missing_one_waits() {
    let admin_url = need_db!();
    let portal = Portal::new(&admin_url).await;
    portal.browser().logged_in(&resident("res")).await;
    let person = admin("off");
    let mut b = portal.browser().logged_in(&person).await;
    portal.idp.set_active(&person.sub, false);
    portal.poll().await;
    assert_eq!(b.get("/admin").await.status, StatusCode::FORBIDDEN);
    assert!(!is_admin(&portal, &person.sub).await);
    // not in the snapshot (deleted, or a new account the directory has not read yet): no answer,
    // 503, the flag stays (the offboarding removes the deleted)
    let person = admin("gone");
    let mut b = portal.browser().logged_in(&person).await;
    portal.idp.remove(&person.sub);
    portal.poll().await;
    assert_eq!(b.get("/admin").await.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(is_admin(&portal, &person.sub).await);
    // a directory that names nobody with access is no answer: 503 once the last good snapshot
    // is older than 30 s, the flag stays
    let empty = Portal::new(&admin_url).await;
    let person = admin("alone");
    let mut b = empty.browser().logged_in(&person).await;
    empty.idp.set_active(&person.sub, false);
    empty.poll().await;
    empty.clock.advance(31);
    assert_eq!(b.get("/admin").await.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(is_admin(&empty, &person.sub).await);
}

#[tokio::test]
async fn test_the_directory_unreachable_refuses_admin_requests_only() {
    let admin_url = need_db!();
    let portal = Portal::new(&admin_url).await;
    let device = someones_device(&portal, false).await;
    let person = admin("down");
    let mut b = portal.browser().logged_in(&person).await;
    b.enrol("apple", "mine").await;
    let mine = newest_device(&portal, &person.sub).await;
    portal.idp.fail_directory(Some(500));
    portal.clock.advance(31); // the login's snapshot is too old now
    let r = b.get("/admin").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(r.is_page() && r.header("retry-after").is_some());
    assert!(r.text().contains("cannot be checked"), "{}", r.text());
    let r = b.get("/api/admin/devices").await;
    assert_eq!((r.status, r.error().as_deref()), (StatusCode::SERVICE_UNAVAILABLE, Some("unavailable")));
    // another person's device needs the right: 503; their own: the resident's view
    assert_eq!(b.get(&format!("/wifi/devices/{device}")).await.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(b.get(&format!("/wifi/devices/{mine}")).await.status, StatusCode::OK);
    assert_eq!(b.get(&format!("/api/devices/{mine}")).await.status, StatusCode::OK);
    // resident pages: unaffected; the right stays in the registry (nothing was decided)
    assert_eq!(b.get("/").await.status, StatusCode::OK);
    assert_eq!(b.get("/api/devices").await.status, StatusCode::OK);
    assert!(is_admin(&portal, &person.sub).await);
    // within the failure pause the directory is not asked again
    let reads = portal.idp.directory_reads();
    assert_eq!(b.get("/admin").await.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(portal.idp.directory_reads(), reads);
    // back: admin again (after the failure pause)
    portal.idp.fail_directory(None);
    portal.clock.advance(6);
    assert_eq!(b.get("/admin").await.status, StatusCode::OK);
}

#[tokio::test]
async fn test_without_the_directory_every_admin_request_is_refused() {
    let admin_url = need_db!();
    let portal = Portal::with(&admin_url, &[("NETPORTAL_DIRECTORY_URL", ""), ("NETPORTAL_DIRECTORY_TOKEN", "")]).await;
    let person = admin("nodir");
    let mut b = portal.browser().logged_in(&person).await;
    assert_eq!(b.get("/admin").await.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(b.get("/api/admin/overview").await.error().as_deref(), Some("unavailable"));
    assert_eq!(b.get("/").await.status, StatusCode::OK);
    assert_eq!(portal.idp.directory_reads(), 0);
}

#[tokio::test]
async fn test_residents_never_ask_the_directory() {
    let admin_url = need_db!();
    let portal = Portal::new(&admin_url).await;
    let device = someones_device(&portal, false).await;
    let mut b = portal.browser().logged_in(&resident("res")).await;
    portal.clock.advance(31); // no fresh snapshot: an admin request would read one
    let reads = portal.idp.directory_reads();
    assert_eq!(b.get("/admin").await.status, StatusCode::FORBIDDEN);
    assert_eq!(b.get(&format!("/wifi/devices/{device}")).await.status, StatusCode::NOT_FOUND);
    assert_eq!(b.get(&format!("/api/devices/{device}")).await.status, StatusCode::NOT_FOUND);
    assert_eq!(b.get("/").await.status, StatusCode::OK);
    assert_eq!(portal.idp.directory_reads(), reads);
}

#[tokio::test]
async fn test_a_snapshot_older_than_the_login_cannot_take_the_right() {
    let admin_url = need_db!();
    let portal = Portal::new(&admin_url).await;
    portal.browser().logged_in(&resident("res")).await;
    // made admin in the provider just now: the login's groups have it, the directory not yet
    let person = admin("new");
    let mut b = portal.browser().logged_in(&person).await;
    portal.idp.set_groups(&person.sub, &["residents"]);
    portal.idp.lag(60);
    portal.clock.advance(31); // the login's snapshot is too old now
    let reads = portal.idp.directory_reads();
    let r = b.get("/admin").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.text());
    assert_eq!(portal.idp.directory_reads(), reads + 1, "read again once");
    assert!(is_admin(&portal, &person.sub).await);
    assert_eq!(b.get("/").await.status, StatusCode::OK, "the session stays");
    // the directory has caught up (and still says no): now it counts
    portal.idp.lag(0);
    assert_eq!(b.get("/admin").await.status, StatusCode::FORBIDDEN);
    assert!(!is_admin(&portal, &person.sub).await);
}
