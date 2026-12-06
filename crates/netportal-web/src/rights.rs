//! The check of admin rights (owner's review 2026-10-29). The registry's admin flag comes from
//! the login (the ID token's groups) and the offboarding round (every 15 min), so someone
//! removed from the admin group would keep admin until the next round. Every request that uses
//! admin rights therefore checks them against the house directory's snapshot
//! (`netportal_offboard::directory`, the contract's rules; this process's token gets the
//! minimal view), never against the identity provider:
//!
//! - only for a person the registry lists as admin (anyone else has no admin right to check);
//! - one snapshot for everyone, used for [`CONFIRMED_FOR`] (30 s) after it was asked for: the
//!   window in which a right taken away in the directory still works (docs/PARITY.md). The
//!   portal polls it every [`POLL_EVERY`] ([`AdminCheck::poll`]), so admin requests rarely wait;
//!   a request that finds no fresh snapshot reads one itself;
//! - fail closed: the directory unreachable, answering an error, a snapshot the contract's rules
//!   refuse, or one that names nobody with Wi-Fi access is [`Verdict::Unknown`] and the admin
//!   request is refused (503); after a failure the directory is not asked again for
//!   [`FAILURE_PAUSE`] (one read at a time in any case; within [`OUTAGE_WINDOW`] of a failure a
//!   request does not wait for a running read but is refused at once). A person the snapshot
//!   does not list (yet: a new account) is `Unknown` too, never a reason to clear the flag.
//!   Resident pages never ask;
//! - the login's groups are newer than a snapshot generated before it: such a snapshot can
//!   confirm the right but not take it away. The check then reads the snapshot again, and if the
//!   directory has not caught up yet, the answer is `Unknown`;
//! - the right gone ([`Verdict::NotAdmin`]: inactive, or out of a policy's or the admin groups):
//!   the caller clears the registry's flag (which ends the person's portal sessions) and refuses
//!   ([`crate::ctx::Ctx::need_admin`]).
//!
//! Without `NETPORTAL_DIRECTORY_URL` and its token there is nothing to check with: every admin
//! request is refused (logged once at the start).

use std::sync::Mutex;
use std::time::Duration;

use netportal_core::config::{Policies, PortalSettings};
use netportal_offboard::directory::{Access, Directory, DirectoryClient};
use time::OffsetDateTime;

use crate::clock::Clock;
use crate::errors::{Sparse, left_out};

const LOG: &str = "netportal.rights";

/// A snapshot counts this long after it was asked for.
pub const CONFIRMED_FOR: time::Duration = time::Duration::seconds(30);
/// The background poll's interval: below [`CONFIRMED_FOR`], so a working directory always has a
/// fresh snapshot here.
pub const POLL_EVERY: Duration = Duration::from_secs(25);
/// After a failed read the directory is not asked again by a request this long (its admin
/// requests meanwhile: 503).
pub const FAILURE_PAUSE: time::Duration = time::Duration::seconds(5);
/// One read of the snapshot waits at most this long.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// After a failed read, this long an admin request does not queue behind a read that is already
/// running: it is refused at once (503). A hanging directory then holds one request (and its
/// registry connection) at a time, not every admin's polling page.
pub const OUTAGE_WINDOW: time::Duration = time::Duration::seconds(60);

static READ_FAILED: Sparse = Sparse::new();

/// What the directory says about a person's admin right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// active, in a policy's groups and in `NETPORTAL_ADMIN_GROUPS`
    Admin,
    /// not (any more): inactive, or out of the groups
    NotAdmin,
    /// it cannot be told now (no usable snapshot, the person not in it, no directory configured)
    Unknown,
}

/// The snapshot in use.
struct Held {
    directory: Directory,
    access: Access,
    /// when it was asked for
    asked: OffsetDateTime,
}

#[derive(Default)]
struct State {
    held: Option<Held>,
    /// when the last read failed; cleared by a read that works
    failed: Option<OffsetDateTime>,
}

/// The checker (one per process).
pub struct AdminCheck {
    client: Option<DirectoryClient>,
    policies: Policies,
    clock: Clock,
    state: Mutex<State>,
    /// one read of the directory at a time
    reading: tokio::sync::Mutex<()>,
}

fn within(now: OffsetDateTime, at: Option<OffsetDateTime>, window: time::Duration) -> bool {
    at.is_some_and(|at| (time::Duration::ZERO..window).contains(&(now - at)))
}

impl AdminCheck {
    /// The checker for the portal's settings (off without the directory).
    pub fn new(settings: &PortalSettings, clock: Clock) -> anyhow::Result<AdminCheck> {
        let client = match &settings.directory {
            Some(directory) => Some(
                DirectoryClient::new(directory, REQUEST_TIMEOUT)
                    .map_err(|e| anyhow::anyhow!("NETPORTAL_DIRECTORY_URL: {e}"))?,
            ),
            None => None,
        };
        Ok(AdminCheck {
            client,
            policies: settings.policies.clone(),
            clock,
            state: Mutex::new(State::default()),
            reading: tokio::sync::Mutex::new(()),
        })
    }

    /// Whether admin rights can be checked at all.
    pub fn enabled(&self) -> bool {
        self.client.is_some()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The verdict of a fresh snapshot; `None` without one, or when only a snapshot generated
    /// after the login could say no.
    fn held_verdict(&self, sub: &str, login_at: Option<OffsetDateTime>, now: OffsetDateTime) -> Option<Verdict> {
        let state = self.state();
        let held = state.held.as_ref().filter(|h| within(now, Some(h.asked), CONFIRMED_FOR))?;
        let after_login = login_at.is_none_or(|at| held.directory.generated_at >= at);
        match held.directory.get(sub) {
            Some(_) if held.access.admins.contains(sub) => Some(Verdict::Admin),
            Some(_) if after_login => Some(Verdict::NotAdmin),
            None if after_login => Some(Verdict::Unknown),
            _ => None,
        }
    }

    /// Read the snapshot once and keep it if it is usable (the caller holds `reading`).
    async fn read(&self, client: &DirectoryClient) {
        let asked = (self.clock)();
        let why = match client.read(asked).await {
            Ok(directory) => {
                let access = directory.access(&self.policies);
                if !access.allowed.is_empty() {
                    let mut state = self.state();
                    state.held = Some(Held { directory, access, asked });
                    state.failed = None;
                    return;
                }
                "the directory names nobody with Wi-Fi access".to_string()
            }
            Err(e) => e.to_string(),
        };
        if let Some(n) = READ_FAILED.due() {
            tracing::warn!(target: LOG, "admin rights cannot be checked: {why}{}", left_out(n));
        }
        self.state().failed = Some((self.clock)());
    }

    /// Read the snapshot now (the background poll; one read at a time).
    pub async fn refresh(&self) {
        if let Some(client) = &self.client {
            let _one = self.reading.lock().await;
            self.read(client).await;
        }
    }

    /// [`AdminCheck::refresh`] every [`POLL_EVERY`], forever (spawned by `serve`).
    pub async fn poll(&self) {
        if !self.enabled() {
            return;
        }
        loop {
            self.refresh().await;
            tokio::time::sleep(POLL_EVERY).await;
        }
    }

    /// The person's admin right now, for a session that began at `login_at` (see the module
    /// documentation).
    pub async fn verify(&self, sub: &str, login_at: Option<OffsetDateTime>) -> Verdict {
        let Some(client) = &self.client else {
            return Verdict::Unknown;
        };
        let now = (self.clock)();
        if let Some(verdict) = self.held_verdict(sub, login_at, now) {
            return verdict;
        }
        let failed = self.state().failed;
        if within(now, failed, FAILURE_PAUSE) {
            return Verdict::Unknown;
        }
        let _one = if within(now, failed, OUTAGE_WINDOW) {
            match self.reading.try_lock() {
                Ok(one) => one,
                Err(_) => return Verdict::Unknown,
            }
        } else {
            self.reading.lock().await
        };
        // another request or the poll may have read it meanwhile
        if let Some(verdict) = self.held_verdict(sub, login_at, (self.clock)()) {
            return verdict;
        }
        self.read(client).await;
        self.held_verdict(sub, login_at, (self.clock)()).unwrap_or(Verdict::Unknown)
    }
}
