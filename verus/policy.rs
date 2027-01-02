//! Verus spec and proof for `crates/san-mateo/src/policy.rs`.
//!
//! Keep this file in step with `src/policy.rs`. The test
//! `policy::verus_bodies_match` compares the function bodies.
//! Run: `verus verus/policy.rs`.
//!
//! The ghost models `LeaseModel` and `RowModel` have no code in `src/`. They
//! state the refresh lease and the version fence of
//! `src/service/connections.rs` and the stores.

use vstd::arithmetic::div_mod::{
    lemma_div_is_ordered, lemma_div_is_ordered_by_denominator, lemma_div_pos_is_pos,
    lemma_fundamental_div_mod, lemma_mod_pos_bound,
};
use vstd::arithmetic::mul::{lemma_mul_inequality, lemma_mul_upper_bound};
use vstd::prelude::*;

verus! {

/// Default refresh margin: 15 minutes.
pub const DEFAULT_REFRESH_BUFFER_MS: u64 = 900_000;
/// Wait after a failed refresh before the next refresh.
pub const REFRESH_COOLDOWN_MS: u64 = 30_000;
/// Number of days with a failed refresh that makes a connection exhausted.
pub const MAX_FAILED_REFRESH_DAYS: u32 = 4;
/// Largest number of attempts for one proxy call.
pub const MAX_ATTEMPTS: u32 = 10;
/// Shortest sync frequency: 30 seconds.
pub const MIN_SYNC_FREQUENCY_MS: u64 = 30_000;

// ------------------------------------------------------------------- expiry

/// Spec: a token is expired when it expires before `now + buffer`.
/// A token that expires at `now` is expired, also with a zero buffer.
pub open spec fn spec_expired(now: int, expires_at: int, buffer: int) -> bool {
    expires_at <= now || expires_at - now < buffer
}

/// Returns `true` when the token must be refreshed now.
pub fn token_expired(now_ms: u64, expires_at_ms: u64, buffer_ms: u64) -> (r: bool)
    ensures
        r == spec_expired(now_ms as int, expires_at_ms as int, buffer_ms as int),
{
    if expires_at_ms <= now_ms {
        true
    } else {
        expires_at_ms - now_ms < buffer_ms
    }
}

/// A larger buffer marks all tokens that a smaller buffer marks.
proof fn lemma_expired_monotonic_in_buffer(now: int, exp: int, b1: int, b2: int)
    requires
        b1 <= b2,
        spec_expired(now, exp, b1),
    ensures
        spec_expired(now, exp, b2),
{
}

/// Time moves forward: an expired token stays expired.
proof fn lemma_expired_stays_expired(t1: int, t2: int, exp: int, buffer: int)
    requires
        t1 <= t2,
        spec_expired(t1, exp, buffer),
    ensures
        spec_expired(t2, exp, buffer),
{
}

/// Converts seconds to ms. It saturates and does not overflow.
pub fn secs_to_ms(secs: u64) -> (r: u64)
    ensures
        secs <= u64::MAX / 1000 ==> r == secs * 1000,
        secs > u64::MAX / 1000 ==> r == u64::MAX,
{
    if secs <= u64::MAX / 1000 {
        secs * 1000
    } else {
        u64::MAX
    }
}

pub open spec fn spec_min(a: int, b: int) -> int {
    if a <= b {
        a
    } else {
        b
    }
}

/// Spec: the expiry instant, capped at `u64::MAX`.
pub open spec fn spec_expires_at(now: int, expires_in: int, in_ms: bool) -> int {
    let d = if in_ms {
        expires_in
    } else {
        spec_min(expires_in * 1000, u64::MAX as int)
    };
    spec_min(now + d, u64::MAX as int)
}

/// Returns the expiry instant for `expires_in` (seconds, or ms if `in_ms`).
pub fn expires_at_ms(now_ms: u64, expires_in: u64, in_ms: bool) -> (r: u64)
    ensures
        r == spec_expires_at(now_ms as int, expires_in as int, in_ms),
        r >= now_ms,
{
    let d = if in_ms {
        expires_in
    } else {
        secs_to_ms(expires_in)
    };
    if now_ms <= u64::MAX - d {
        now_ms + d
    } else {
        u64::MAX
    }
}

/// Returns the wait until `at_ms`. A past instant gives zero.
pub fn wait_until_ms(now_ms: u64, at_ms: u64) -> (r: u64)
    ensures
        at_ms > now_ms ==> r == at_ms - now_ms,
        at_ms <= now_ms ==> r == 0,
{
    if at_ms > now_ms {
        at_ms - now_ms
    } else {
        0
    }
}

/// Returns `true` while a session is live. It ends at `expires_at_ms`.
pub fn session_live(now_ms: u64, expires_at_ms: u64) -> (r: bool)
    ensures
        r == (now_ms < expires_at_ms),
{
    now_ms < expires_at_ms
}

// ----------------------------------------------------------- refresh gate

/// What the refresh code does next.
pub enum Gate {
    /// Do the refresh.
    Proceed,
    /// A refresh failed a short time ago. Wait.
    Cooldown,
    /// The refresh failed on too many days. Stop.
    Exhausted,
}

/// Spec: the last failure is inside the cooldown window.
pub open spec fn spec_in_cooldown(last_failure: Option<u64>, now: int, cooldown: int) -> bool {
    match last_failure {
        Some(t) => now - (t as int) < cooldown,
        None => false,
    }
}

/// Decides if a refresh can start. `force` skips the checks.
pub fn refresh_gate(
    force: bool,
    exhausted: bool,
    last_failure_ms: Option<u64>,
    now_ms: u64,
    cooldown_ms: u64,
) -> (g: Gate)
    ensures
        // Each gate value holds exactly in its case.
        g is Proceed <==> (force || (!exhausted && !spec_in_cooldown(
            last_failure_ms,
            now_ms as int,
            cooldown_ms as int,
        ))),
        g is Exhausted <==> (!force && exhausted),
        g is Cooldown <==> (!force && !exhausted && spec_in_cooldown(
            last_failure_ms,
            now_ms as int,
            cooldown_ms as int,
        )),
{
    if force {
        return Gate::Proceed;
    }
    if exhausted {
        return Gate::Exhausted;
    }
    match last_failure_ms {
        Some(t) => {
            if now_ms < t || now_ms - t < cooldown_ms {
                Gate::Cooldown
            } else {
                Gate::Proceed
            }
        }
        None => Gate::Proceed,
    }
}

/// Spec: the failure count after one more failure on day `today`.
pub open spec fn spec_failure_count(attempts: int, last_day: Option<u64>, today: int) -> int {
    match last_day {
        Some(d) => if d as int == today {
            attempts
        } else {
            spec_min(attempts + 1, u32::MAX as int)
        }
        None => spec_min(attempts + 1, u32::MAX as int),
    }
}

/// Counts a refresh failure. The count goes up at most one time each day.
/// Returns the new count and `true` when the connection is exhausted.
pub fn record_failure(attempts: u32, last_failure_day: Option<u64>, today: u64, max_days: u32) -> (r: (
    u32,
    bool,
))
    ensures
        r.0 == spec_failure_count(attempts as int, last_failure_day, today as int),
        r.0 >= attempts,
        r.0 <= attempts + 1,
        r.1 == (r.0 >= max_days),
{
    let same_day = match last_failure_day {
        Some(d) => d == today,
        None => false,
    };
    let next = if same_day || attempts == u32::MAX {
        attempts
    } else {
        attempts + 1
    };
    (next, next >= max_days)
}

/// Failures on `max_days` different days make the connection exhausted.
proof fn lemma_exhausted_after_max_days(max_days: u32)
    ensures
        spec_failure_count(max_days as int - 1, None, 0) >= max_days as int || max_days == 0,
{
}

/// Spec: the failure count after one failure on each day in `days`, in order.
pub open spec fn spec_count_over(days: Seq<u64>) -> int
    decreases days.len(),
{
    if days.len() == 0 {
        0
    } else {
        let before = days.drop_last();
        let last_day = if before.len() == 0 {
            None
        } else {
            Some(before.last())
        };
        spec_failure_count(spec_count_over(before), last_day, days.last() as int)
    }
}

/// Failures on days that go up count one each. So failures on
/// `MAX_FAILED_REFRESH_DAYS` different days give an exhausted connection.
proof fn lemma_failures_on_rising_days(days: Seq<u64>)
    requires
        days.len() <= u32::MAX,
        forall|i: int| 0 < i < days.len() ==> days[i - 1] < #[trigger] days[i],
    ensures
        spec_count_over(days) == days.len(),
        days.len() >= MAX_FAILED_REFRESH_DAYS ==> spec_count_over(days) >= MAX_FAILED_REFRESH_DAYS,
    decreases days.len(),
{
    if days.len() > 0 {
        let before = days.drop_last();
        assert forall|i: int| 0 < i < before.len() implies before[i - 1] < #[trigger] before[i] by {
            assert(before[i - 1] == days[i - 1]);
            assert(before[i] == days[i]);
        }
        lemma_failures_on_rising_days(before);
        let n = before.len() as int;
        assert(spec_count_over(before) == n);
        if before.len() > 0 {
            let prev = before.last();
            assert(prev == days[days.len() - 2]);
            assert(prev < days.last());
            assert(spec_failure_count(n, Some(prev), days.last() as int) == n + 1);
        } else {
            assert(spec_failure_count(0, None, days.last() as int) == 1);
        }
    }
}

/// More failures on one day do not change the count.
proof fn lemma_same_day_counts_once(attempts: int, day: u64)
    ensures
        spec_failure_count(attempts, Some(day), day as int) == attempts,
{
}

/// Returns the sync frequency, raised to the minimum.
pub fn sync_frequency_ms(requested_ms: u64) -> (r: u64)
    ensures
        r >= MIN_SYNC_FREQUENCY_MS,
        requested_ms >= MIN_SYNC_FREQUENCY_MS ==> r == requested_ms,
        requested_ms < MIN_SYNC_FREQUENCY_MS ==> r == MIN_SYNC_FREQUENCY_MS,
{
    if requested_ms < MIN_SYNC_FREQUENCY_MS {
        MIN_SYNC_FREQUENCY_MS
    } else {
        requested_ms
    }
}

// ------------------------------------------------------------------ backoff

/// Spec: `initial * 2^(attempt - 1)`, capped at `cap`.
pub open spec fn spec_backoff(initial: int, attempt: int, cap: int) -> int
    decreases attempt,
{
    if attempt <= 1 {
        spec_min(initial, cap)
    } else {
        spec_min(spec_backoff(initial, attempt - 1, cap) * 2, cap)
    }
}

proof fn lemma_backoff_bounds(initial: int, attempt: int, cap: int)
    requires
        initial >= 0,
        cap >= 0,
    ensures
        0 <= spec_backoff(initial, attempt, cap) <= cap,
    decreases attempt,
{
    if attempt > 1 {
        lemma_backoff_bounds(initial, attempt - 1, cap);
    }
}

/// The backoff does not decrease from one attempt to the next.
proof fn lemma_backoff_monotonic(initial: int, attempt: int, cap: int)
    requires
        initial >= 0,
        cap >= 0,
        attempt >= 1,
    ensures
        spec_backoff(initial, attempt, cap) <= spec_backoff(initial, attempt + 1, cap),
{
    lemma_backoff_bounds(initial, attempt, cap);
}

/// Once the backoff is at the cap, it stays at the cap.
proof fn lemma_backoff_stays_at_cap(initial: int, i: int, j: int, cap: int)
    requires
        cap >= 0,
        1 <= i <= j,
        spec_backoff(initial, i, cap) == cap,
    ensures
        spec_backoff(initial, j, cap) == cap,
    decreases j - i,
{
    if j > i {
        lemma_backoff_stays_at_cap(initial, i, j - 1, cap);
    }
}

/// Once the backoff is zero, it stays zero.
proof fn lemma_backoff_stays_at_zero(initial: int, i: int, j: int, cap: int)
    requires
        cap >= 0,
        1 <= i <= j,
        spec_backoff(initial, i, cap) == 0,
    ensures
        spec_backoff(initial, j, cap) == 0,
    decreases j - i,
{
    if j > i {
        lemma_backoff_stays_at_zero(initial, i, j - 1, cap);
    }
}

/// Returns the wait in ms before retry number `attempt` (1-based).
pub fn backoff_ms(initial_ms: u64, attempt: u32, cap_ms: u64) -> (r: u64)
    ensures
        r <= cap_ms,
        r == spec_backoff(initial_ms as int, attempt as int, cap_ms as int),
{
    let mut b: u64 = if initial_ms <= cap_ms {
        initial_ms
    } else {
        cap_ms
    };
    let mut i: u32 = 1;
    while i < attempt
        invariant
            1 <= i,
            attempt == 0 ==> i == 1,
            attempt >= 1 ==> i <= attempt,
            b <= cap_ms,
            b == spec_backoff(initial_ms as int, i as int, cap_ms as int),
        decreases attempt - i,
    {
        if b == cap_ms || b == 0 {
            proof {
                if b == cap_ms {
                    lemma_backoff_stays_at_cap(initial_ms as int, i as int, attempt as int, cap_ms as int);
                } else {
                    lemma_backoff_stays_at_zero(initial_ms as int, i as int, attempt as int, cap_ms as int);
                }
            }
            return b;
        }
        b = if cap_ms - b <= b {
            cap_ms
        } else {
            b * 2
        };
        i += 1;
    }
    assert(attempt == 0 ==> spec_backoff(initial_ms as int, attempt as int, cap_ms as int)
        == spec_backoff(initial_ms as int, 1, cap_ms as int));
    b
}

// ------------------------------------------------------------ retry decision

/// The class of one upstream attempt.
pub enum Outcome {
    /// HTTP 1xx, 2xx or 3xx.
    Success,
    /// HTTP 429, or a provider header that says no calls remain.
    RateLimited,
    /// HTTP 5xx.
    ServerError,
    /// No HTTP reply: connect error or timeout.
    NetworkError,
    /// Other HTTP 4xx.
    ClientError,
}

/// What the proxy does next.
pub enum Step {
    /// Return the reply as it is.
    Done,
    /// Wait this many ms, then send again.
    Retry(u64),
    /// Stop. Return the last reply or error.
    GiveUp,
}

/// Retry rules for one call.
pub struct RetryRule {
    /// Attempts in total. Values above `MAX_ATTEMPTS` count as `MAX_ATTEMPTS`.
    pub max_attempts: u32,
    /// First backoff.
    pub initial_backoff_ms: u64,
    /// Largest wait before a retry.
    pub max_wait_ms: u64,
}

/// Spec: a retry is allowed for this outcome.
/// `opted_in` is `true` when the caller or the provider lists the status.
pub open spec fn spec_retryable(outcome: Outcome, idempotent: bool, opted_in: bool) -> bool {
    match outcome {
        Outcome::Success => false,
        Outcome::RateLimited => true,
        Outcome::ServerError | Outcome::NetworkError => idempotent || opted_in,
        Outcome::ClientError => opted_in,
    }
}

pub open spec fn spec_cap_attempts(max_attempts: u32) -> int {
    spec_min(max_attempts as int, MAX_ATTEMPTS as int)
}

/// Decides the next step after attempt number `attempt` (1-based).
pub fn decide(
    outcome: Outcome,
    attempt: u32,
    idempotent: bool,
    opted_in: bool,
    header_wait_ms: Option<u64>,
    rule: &RetryRule,
) -> (s: Step)
    ensures
        // Bounded attempts, also for a large `max_attempts`.
        s is Retry ==> attempt < spec_cap_attempts(rule.max_attempts),
        // Bounded wait.
        s is Retry ==> s->Retry_0 <= rule.max_wait_ms,
        // A write call never repeats after a 5xx or a network error,
        // unless the caller opts in.
        s is Retry ==> spec_retryable(outcome, idempotent, opted_in),
        // An outcome that is not retryable ends the call with `Done`.
        !spec_retryable(outcome, idempotent, opted_in) ==> s is Done,
        s is Done ==> !spec_retryable(outcome, idempotent, opted_in),
        // A retry with a header waits exactly as long as the header says.
        (s is Retry && header_wait_ms is Some) ==> s->Retry_0 == header_wait_ms->Some_0,
        // A retry with no header waits exactly the capped backoff.
        (s is Retry && header_wait_ms is None) ==> s->Retry_0 == spec_backoff(
            rule.initial_backoff_ms as int,
            attempt as int,
            rule.max_wait_ms as int,
        ),
        // A retryable outcome with attempts left and a wait in the cap retries.
        (spec_retryable(outcome, idempotent, opted_in) && attempt < spec_cap_attempts(
            rule.max_attempts,
        ) && (match header_wait_ms {
            Some(w) => w <= rule.max_wait_ms,
            None => true,
        })) ==> s is Retry,
{
    let retryable = match outcome {
        Outcome::Success => false,
        Outcome::RateLimited => true,
        Outcome::ServerError | Outcome::NetworkError => idempotent || opted_in,
        Outcome::ClientError => opted_in,
    };
    if !retryable {
        return Step::Done;
    }
    let max = if rule.max_attempts < MAX_ATTEMPTS {
        rule.max_attempts
    } else {
        MAX_ATTEMPTS
    };
    if attempt >= max {
        return Step::GiveUp;
    }
    let wait = match header_wait_ms {
        Some(w) => w,
        None => backoff_ms(rule.initial_backoff_ms, attempt, rule.max_wait_ms),
    };
    if wait <= rule.max_wait_ms {
        Step::Retry(wait)
    } else {
        Step::GiveUp
    }
}

/// One step of the proxy loop: a retry at `attempt < max` gives a next
/// attempt that is still `<= max`. The loop is in `src/service/proxying.rs`. Tests check it.
proof fn lemma_attempts_bounded(attempt: u32, max_attempts: u32)
    requires
        attempt < spec_cap_attempts(max_attempts),
    ensures
        attempt + 1 <= MAX_ATTEMPTS,
{
}

// ------------------------------------------------------------ refresh lease

/// Spec: `owner` can take the lease at `now`. A lease is free when no one
/// holds it, when `owner` holds it, or when it ended at or before `now`.
pub open spec fn spec_lease_free(held: bool, holder_is_owner: bool, until: int, now: int) -> bool {
    !held || holder_is_owner || until <= now
}

/// Returns `true` when an owner can take a lease now.
/// `held`: a lease row exists. `holder_is_owner`: the row has this owner.
pub fn lease_free(held: bool, holder_is_owner: bool, until_ms: u64, now_ms: u64) -> (r: bool)
    ensures
        r == spec_lease_free(held, holder_is_owner, until_ms as int, now_ms as int),
{
    !held || holder_is_owner || until_ms <= now_ms
}

/// Returns the end of a lease taken at `now_ms` for `ttl_ms`. It saturates.
pub fn lease_until_ms(now_ms: u64, ttl_ms: u64) -> (r: u64)
    ensures
        r == spec_min(now_ms + ttl_ms, u64::MAX as int),
        r >= now_ms,
{
    if now_ms <= u64::MAX - ttl_ms {
        now_ms + ttl_ms
    } else {
        u64::MAX
    }
}

/// Returns the time limit of a token call in a lease of `ttl_ms`: 3/4 of
/// the lease life, rounded up.
pub fn token_call_limit_ms(ttl_ms: u64) -> (r: u64)
    ensures
        r <= ttl_ms,
        4 * (r as int) >= 3 * (ttl_ms as int),
        ttl_ms >= 4 ==> r < ttl_ms,
{
    ttl_ms - ttl_ms / 4
}

/// Ghost model of the lease row of one connection. Owners are numbers.
pub struct LeaseModel {
    pub holder: Option<int>,
    pub until: int,
}

/// Spec: `try_lease`. Returns `true` and the new row, or `false` and the
/// same row.
pub open spec fn spec_acquire(l: LeaseModel, owner: int, now: int, ttl: int) -> (bool, LeaseModel) {
    if spec_lease_free(l.holder is Some, l.holder == Some(owner), l.until, now) {
        (true, LeaseModel { holder: Some(owner), until: now + ttl })
    } else {
        (false, l)
    }
}

/// Spec: `release_lease`. Only the holder can give the lease back.
pub open spec fn spec_release(l: LeaseModel, owner: int) -> LeaseModel {
    if l.holder == Some(owner) {
        LeaseModel { holder: None, until: l.until }
    } else {
        l
    }
}

/// Mutual exclusion: while a lease of `a` has not ended, a different owner
/// cannot take it.
proof fn lemma_lease_exclusive(l: LeaseModel, a: int, b: int, t1: int, t2: int, ttl: int)
    requires
        spec_acquire(l, a, t1, ttl).0,
        a != b,
        t2 < t1 + ttl,
    ensures
        !spec_acquire(spec_acquire(l, a, t1, ttl).1, b, t2, ttl).0,
        spec_acquire(spec_acquire(l, a, t1, ttl).1, b, t2, ttl).1 == spec_acquire(l, a, t1, ttl).1,
{
}

/// Only the holder can give the lease back. The release of another owner
/// does not change the row.
proof fn lemma_release_needs_the_holder(l: LeaseModel, a: int, b: int)
    requires
        l.holder == Some(a),
        a != b,
    ensures
        spec_release(l, b) == l,
        spec_release(l, a).holder is None,
{
}

/// A crashed holder blocks other owners for at most `ttl`: at `until` the
/// lease is free for all owners.
proof fn lemma_lease_ends(l: LeaseModel, a: int, b: int, t1: int, t2: int, ttl: int)
    requires
        spec_acquire(l, a, t1, ttl).0,
        t2 >= t1 + ttl,
    ensures
        spec_acquire(spec_acquire(l, a, t1, ttl).1, b, t2, ttl).0,
{
}

/// The holder can renew its lease at any time.
proof fn lemma_holder_renews(l: LeaseModel, a: int, now: int, ttl: int)
    requires
        l.holder == Some(a),
    ensures
        spec_acquire(l, a, now, ttl).0,
{
}

/// A token call that starts after the grant and stops at the time limit
/// ends before the lease ends. So no other owner holds the lease while the
/// call runs.
proof fn lemma_token_call_inside_lease(grant: int, start: int, ttl: u64)
    requires
        ttl >= 4,
        grant <= start <= grant + ttl as int - (ttl as int - ttl as int / 4),
    ensures
        start + (ttl as int - ttl as int / 4) <= grant + ttl as int,
        grant + (ttl as int - ttl as int / 4) < grant + ttl as int,
{
}

// ------------------------------------------------------------ refresh fence

/// Ghost model of a connection row: its version and the generation of its
/// sealed credentials. Each new set of credentials has a new generation.
pub struct RowModel {
    pub version: int,
    pub creds: int,
}

/// The result of one refresh write.
pub enum WriteModel {
    /// The fence and the version check passed. The row has the result.
    Stored,
    /// Other credentials are stored (a reconnect or another refresh).
    Superseded,
    /// The version changed after the read. Read again and try again.
    Lost,
}

/// One refresh write.
pub struct WriteReq {
    /// The credentials that the refresh started from.
    pub from: int,
    /// The row version that the write read.
    pub read_version: int,
    /// The new credentials.
    pub fresh: int,
}

/// Spec: `try_write_refresh` and `update_connection`. First the fence
/// (the stored credentials are `from`), then the compare and set of the
/// version. A stored write adds one to the version.
pub open spec fn spec_write(row: RowModel, w: WriteReq) -> (WriteModel, RowModel) {
    if row.creds != w.from {
        (WriteModel::Superseded, row)
    } else if row.version != w.read_version {
        (WriteModel::Lost, row)
    } else {
        (WriteModel::Stored, RowModel { version: row.version + 1, creds: w.fresh })
    }
}

/// A write that is not stored does not change the row.
proof fn lemma_failed_write_changes_nothing(row: RowModel, w: WriteReq)
    requires
        !(spec_write(row, w).0 is Stored),
    ensures
        spec_write(row, w).1 == row,
{
}

/// A refresh never writes over credentials that it did not start from.
/// So the newer credentials of a reconnect stay.
proof fn lemma_fence_keeps_newer_credentials(row: RowModel, w: WriteReq)
    requires
        row.creds != w.from,
    ensures
        spec_write(row, w).0 is Superseded,
        spec_write(row, w).1 == row,
{
}

/// No lost update: two writes that read the same row cannot both be
/// stored, when each write makes new credentials.
proof fn lemma_one_of_two_writes(row: RowModel, w1: WriteReq, w2: WriteReq)
    requires
        w1.read_version == row.version,
        w2.read_version == row.version,
        w1.from == row.creds,
        w2.from == row.creds,
        w1.fresh != row.creds,
    ensures
        spec_write(row, w1).0 is Stored,
        !(spec_write(spec_write(row, w1).1, w2).0 is Stored),
{
}

/// Spec: apply writes in order.
pub open spec fn spec_apply(row: RowModel, ws: Seq<WriteReq>) -> RowModel
    decreases ws.len(),
{
    if ws.len() == 0 {
        row
    } else {
        spec_write(spec_apply(row, ws.drop_last()), ws.last()).1
    }
}

/// Spec: the number of stored writes.
pub open spec fn spec_stored(row: RowModel, ws: Seq<WriteReq>) -> int
    decreases ws.len(),
{
    if ws.len() == 0 {
        0
    } else {
        let before = spec_apply(row, ws.drop_last());
        spec_stored(row, ws.drop_last()) + if spec_write(before, ws.last()).0 is Stored {
            1int
        } else {
            0int
        }
    }
}

/// The version counts the stored writes. So it never goes down, and a
/// version that a write read identifies one row state.
proof fn lemma_version_counts_writes(row: RowModel, ws: Seq<WriteReq>)
    ensures
        spec_apply(row, ws).version == row.version + spec_stored(row, ws),
        spec_apply(row, ws).version >= row.version,
    decreases ws.len(),
{
    if ws.len() > 0 {
        lemma_version_counts_writes(row, ws.drop_last());
    }
}

// --------------------------------------------------------------- SSRF check

/// Spec: `x` is in the IPv4 network `net/len`.
pub open spec fn spec_in_net4(x: u32, net: u32, len: u32) -> bool {
    len == 0 || (x >> (32 - len) as u32) == (net >> (32 - len) as u32)
}

/// Spec: the internal IPv4 networks. They are not public unicast.
pub open spec fn spec_internal4(x: u32) -> bool {
    spec_in_net4(x, 0x0000_0000, 8)  // "this network"
    || spec_in_net4(x, 0x0a00_0000, 8)  // private
    || spec_in_net4(x, 0x6440_0000, 10)  // shared (CGNAT)
    || spec_in_net4(x, 0x7f00_0000, 8)  // loopback
    || spec_in_net4(x, 0xa9fe_0000, 16)  // link-local
    || spec_in_net4(x, 0xac10_0000, 12)  // private
    || spec_in_net4(x, 0xc0a8_0000, 16)  // private
    || spec_in_net4(x, 0xc612_0000, 15)  // benchmark
    || spec_in_net4(x, 0xe000_0000, 3)  // multicast, reserved, broadcast
}

/// Returns `true` for an IPv4 address (as `u32`) that is not public unicast.
pub fn ipv4_internal(x: u32) -> (r: bool)
    ensures
        r == spec_internal4(x),
{
    proof {
        assert(((x & 0xff00_0000u32) == 0x0000_0000u32) == ((x >> 24u32) == (0x0000_0000u32 >> 24u32))) by (bit_vector);
        assert(((x & 0xff00_0000u32) == 0x0a00_0000u32) == ((x >> 24u32) == (0x0a00_0000u32 >> 24u32))) by (bit_vector);
        assert(((x & 0xffc0_0000u32) == 0x6440_0000u32) == ((x >> 22u32) == (0x6440_0000u32 >> 22u32))) by (bit_vector);
        assert(((x & 0xff00_0000u32) == 0x7f00_0000u32) == ((x >> 24u32) == (0x7f00_0000u32 >> 24u32))) by (bit_vector);
        assert(((x & 0xffff_0000u32) == 0xa9fe_0000u32) == ((x >> 16u32) == (0xa9fe_0000u32 >> 16u32))) by (bit_vector);
        assert(((x & 0xfff0_0000u32) == 0xac10_0000u32) == ((x >> 20u32) == (0xac10_0000u32 >> 20u32))) by (bit_vector);
        assert(((x & 0xffff_0000u32) == 0xc0a8_0000u32) == ((x >> 16u32) == (0xc0a8_0000u32 >> 16u32))) by (bit_vector);
        assert(((x & 0xfffe_0000u32) == 0xc612_0000u32) == ((x >> 17u32) == (0xc612_0000u32 >> 17u32))) by (bit_vector);
        assert(((x & 0xe000_0000u32) == 0xe000_0000u32) == ((x >> 29u32) == (0xe000_0000u32 >> 29u32))) by (bit_vector);
    }
    (x & 0xff00_0000) == 0x0000_0000
        || (x & 0xff00_0000) == 0x0a00_0000
        || (x & 0xffc0_0000) == 0x6440_0000
        || (x & 0xff00_0000) == 0x7f00_0000
        || (x & 0xffff_0000) == 0xa9fe_0000
        || (x & 0xfff0_0000) == 0xac10_0000
        || (x & 0xffff_0000) == 0xc0a8_0000
        || (x & 0xfffe_0000) == 0xc612_0000
        || (x & 0xe000_0000) == 0xe000_0000
}

/// Spec: the IPv4 address in two IPv6 segments.
pub open spec fn spec_v4_of(hi: u16, lo: u16) -> u32 {
    ((hi as int) * 65536 + lo as int) as u32
}

/// Returns the IPv4 address in two IPv6 segments.
pub fn ipv4_of_segments(hi: u16, lo: u16) -> (r: u32)
    ensures
        r == spec_v4_of(hi, lo),
        r as int == (hi as int) * 65536 + lo as int,
{
    proof {
        assert((((hi as u32) << 16u32) | (lo as u32)) == (hi as u32) * 65536u32 + (lo as u32)) by (bit_vector);
    }
    ((hi as u32) << 16) | (lo as u32)
}

/// Spec: `s` is in the network `net/len` of the first IPv6 segment.
pub open spec fn spec_in_net16(s: u16, net: u16, len: u16) -> bool {
    len == 0 || (s >> (16 - len) as u16) == (net >> (16 - len) as u16)
}

/// Spec: the IPv6 address has an IPv4 address in it. Mapped
/// (`::ffff:0:0/96`), compatible (`::/96`), NAT64 (`64:ff9b::/96`) or 6to4
/// (`2002::/16`). Returns the IPv4 address.
pub open spec fn spec_embedded4(s: [u16; 8]) -> Option<u32> {
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && (s[5] == 0xffff || s[5] == 0) {
        Some(spec_v4_of(s[6], s[7]))
    } else if s[0] == 0x64 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        Some(spec_v4_of(s[6], s[7]))
    } else if s[0] == 0x2002 {
        Some(spec_v4_of(s[1], s[2]))
    } else {
        None
    }
}

/// Spec: the internal IPv6 addresses. An address with an IPv4 address in it
/// uses the IPv4 rule. `::` and `::1` are compatible forms of `0.0.0.0` and
/// `0.0.0.1`, so they are internal.
pub open spec fn spec_internal6(s: [u16; 8]) -> bool {
    match spec_embedded4(s) {
        Some(v4) => spec_internal4(v4),
        None => (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1)  // local NAT64
        || spec_in_net16(s[0], 0xfc00, 7)  // unique local
        || spec_in_net16(s[0], 0xfe80, 10)  // link-local
        || spec_in_net16(s[0], 0xfec0, 10)  // site-local
        || spec_in_net16(s[0], 0xff00, 8),  // multicast
    }
}

/// Returns `true` for an IPv6 address (as segments) that is not public unicast.
pub fn ipv6_internal(s: [u16; 8]) -> (r: bool)
    ensures
        r == spec_internal6(s),
{
    let first = s[0];
    proof {
        assert(((first & 0xfe00u16) == 0xfc00u16) == ((first >> 9u16) == (0xfc00u16 >> 9u16))) by (bit_vector);
        assert(((first & 0xffc0u16) == 0xfe80u16) == ((first >> 6u16) == (0xfe80u16 >> 6u16))) by (bit_vector);
        assert(((first & 0xffc0u16) == 0xfec0u16) == ((first >> 6u16) == (0xfec0u16 >> 6u16))) by (bit_vector);
        assert(((first & 0xff00u16) == 0xff00u16) == ((first >> 8u16) == (0xff00u16 >> 8u16))) by (bit_vector);
    }
    let zero = s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0;
    if first == 0 && zero && (s[5] == 0xffff || s[5] == 0) {
        return ipv4_internal(ipv4_of_segments(s[6], s[7]));
    }
    if first == 0x64 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        return ipv4_internal(ipv4_of_segments(s[6], s[7]));
    }
    if first == 0x2002 {
        return ipv4_internal(ipv4_of_segments(s[1], s[2]));
    }
    (first == 0x64 && s[1] == 0xff9b && s[2] == 1)
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        || (first & 0xffc0) == 0xfec0
        || (first & 0xff00) == 0xff00
}

/// No way around the IPv4 rule: each IPv6 form of an internal IPv4 address
/// is internal.
proof fn lemma_embedded_internal_is_internal(s: [u16; 8])
    requires
        spec_embedded4(s) is Some,
        spec_internal4(spec_embedded4(s)->Some_0),
    ensures
        spec_internal6(s),
{
}

/// No false positive for global unicast: an address in `2000::/3` that is
/// not 6to4 is public.
proof fn lemma_global_unicast_is_public(s: [u16; 8])
    requires
        spec_in_net16(s[0], 0x2000, 3),
        s[0] != 0x2002,
    ensures
        !spec_internal6(s),
{
    let f = s[0];
    assert(((f >> 13u16) == (0x2000u16 >> 13u16)) ==> !((f >> 9u16) == (0xfc00u16 >> 9u16))
        && !((f >> 6u16) == (0xfe80u16 >> 6u16)) && !((f >> 6u16) == (0xfec0u16 >> 6u16))
        && !((f >> 8u16) == (0xff00u16 >> 8u16)) && f != 0 && f != 0x64) by (bit_vector);
}

/// The public neighbours of the internal IPv4 networks are public.
proof fn lemma_public_neighbours()
    ensures
        !spec_internal4(0x643f_ffffu32),  // 100.63.255.255
        !spec_internal4(0x6480_0000u32),  // 100.128.0.0
        !spec_internal4(0xac0f_ffffu32),  // 172.15.255.255
        !spec_internal4(0xac20_0000u32),  // 172.32.0.0
        !spec_internal4(0xc611_ffffu32),  // 198.17.255.255
        !spec_internal4(0xc614_0000u32),  // 198.20.0.0
        !spec_internal4(0xdfff_ffffu32),  // 223.255.255.255
        !spec_internal4(0x0808_0808u32),  // 8.8.8.8
        !spec_internal4(0x0100_0000u32),  // 1.0.0.0
{
    assert(!spec_internal4(0x643f_ffffu32)) by (compute);
    assert(!spec_internal4(0x6480_0000u32)) by (compute);
    assert(!spec_internal4(0xac0f_ffffu32)) by (compute);
    assert(!spec_internal4(0xac20_0000u32)) by (compute);
    assert(!spec_internal4(0xc611_ffffu32)) by (compute);
    assert(!spec_internal4(0xc614_0000u32)) by (compute);
    assert(!spec_internal4(0xdfff_ffffu32)) by (compute);
    assert(!spec_internal4(0x0808_0808u32)) by (compute);
    assert(!spec_internal4(0x0100_0000u32)) by (compute);
}

// ------------------------------------------------- inbound webhooks

/// What San Mateo does with an inbound provider webhook.
pub enum WebhookCheck {
    /// The signature is present, the secret is set, and both match. Forward.
    Verified,
    /// No signature or no secret, and the integration allows unverified
    /// webhooks. Forward with the unverified flag.
    Unverified,
    /// Refuse the webhook. Forward nothing.
    Reject,
}

/// Spec: the webhook has a signature that San Mateo can check.
pub open spec fn spec_checkable(secret_set: bool, signature_present: bool) -> bool {
    secret_set && signature_present
}

/// Decides what to do with an inbound webhook. `signature_valid` and
/// `fresh` have a meaning only when the signature is checkable.
pub fn webhook_check(
    secret_set: bool,
    signature_present: bool,
    signature_valid: bool,
    fresh: bool,
    allow_unverified: bool,
) -> (r: WebhookCheck)
    ensures
        // Each value holds exactly in its case.
        r is Verified <==> (spec_checkable(secret_set, signature_present) && signature_valid
            && fresh),
        r is Unverified <==> (!spec_checkable(secret_set, signature_present) && allow_unverified),
        r is Reject <==> ((spec_checkable(secret_set, signature_present) && !(signature_valid
            && fresh)) || (!spec_checkable(secret_set, signature_present) && !allow_unverified)),
        r == spec_webhook_check(secret_set, signature_present, signature_valid, fresh, allow_unverified),
{
    if secret_set && signature_present {
        if signature_valid && fresh {
            WebhookCheck::Verified
        } else {
            WebhookCheck::Reject
        }
    } else if allow_unverified {
        WebhookCheck::Unverified
    } else {
        WebhookCheck::Reject
    }
}

/// Spec: the decision of [`webhook_check`].
pub open spec fn spec_webhook_check(
    secret_set: bool,
    signature_present: bool,
    signature_valid: bool,
    fresh: bool,
    allow_unverified: bool,
) -> WebhookCheck {
    if spec_checkable(secret_set, signature_present) {
        if signature_valid && fresh {
            WebhookCheck::Verified
        } else {
            WebhookCheck::Reject
        }
    } else if allow_unverified {
        WebhookCheck::Unverified
    } else {
        WebhookCheck::Reject
    }
}

/// The code and the spec give the same decision.
proof fn lemma_check_is_the_spec(s: bool, p: bool, v: bool, f: bool, a: bool)
    ensures
        ({
            let r = spec_webhook_check(s, p, v, f, a);
            &&& (r is Verified <==> (spec_checkable(s, p) && v && f))
            &&& (r is Unverified <==> (!spec_checkable(s, p) && a))
        }),
{
}

/// A wrong or stale signature is never forwarded, even when the integration
/// allows unverified webhooks.
proof fn lemma_bad_signature_is_never_forwarded(v: bool, f: bool, a: bool)
    requires
        !(v && f),
    ensures
        spec_webhook_check(true, true, v, f, a) is Reject,
{
}

/// Without the setting, only a verified webhook is forwarded.
proof fn lemma_default_forwards_only_verified(s: bool, p: bool, v: bool, f: bool)
    ensures
        !(spec_webhook_check(s, p, v, f, false) is Unverified),
        spec_webhook_check(s, p, v, f, false) is Verified ==> (s && p && v && f),
{
}

/// The setting never changes the decision for a checkable signature.
proof fn lemma_setting_does_not_touch_checked(v: bool, f: bool)
    ensures
        spec_webhook_check(true, true, v, f, true) == spec_webhook_check(true, true, v, f, false),
{
}

/// Spec: the distance between two instants is at most `tolerance`.
pub open spec fn spec_fresh(now: int, at: int, tolerance: int) -> bool {
    if now >= at {
        now - at <= tolerance
    } else {
        at - now <= tolerance
    }
}

/// Returns `true` when the timestamp `at_ms` of a webhook is at most
/// `tolerance_ms` from `now_ms`, in the past or the future. No overflow.
pub fn webhook_fresh(now_ms: u64, at_ms: u64, tolerance_ms: u64) -> (r: bool)
    ensures
        r == spec_fresh(now_ms as int, at_ms as int, tolerance_ms as int),
{
    if now_ms >= at_ms {
        now_ms - at_ms <= tolerance_ms
    } else {
        at_ms - now_ms <= tolerance_ms
    }
}

/// A replay with an old timestamp is stale: it stays stale as time goes on.
proof fn lemma_stale_stays_stale(t1: int, t2: int, at: int, tolerance: int)
    requires
        t1 >= at,
        t2 >= t1,
        !spec_fresh(t1, at, tolerance),
    ensures
        !spec_fresh(t2, at, tolerance),
{
}

// ---------------------------------------------------------------- API key scopes

/// The wildcard code: any resource or any action.
pub const SCOPE_ANY: u8 = 0;
/// Action `list`.
pub const ACT_LIST: u8 = 1;
/// Action `list_credentials`: `list` and the credentials.
pub const ACT_LIST_CREDENTIALS: u8 = 2;
/// Action `read`.
pub const ACT_READ: u8 = 3;
/// Action `read_credentials`: `read` and the credentials.
pub const ACT_READ_CREDENTIALS: u8 = 4;

/// Spec: a granted scope covers a required scope. The resource must match
/// or be the wildcard. The action must match or be the wildcard, and a
/// credentials action also covers its plain action.
pub open spec fn spec_scope_grants(g_res: u8, g_act: u8, r_res: u8, r_act: u8) -> bool {
    (g_res == SCOPE_ANY || g_res == r_res) && (g_act == SCOPE_ANY || g_act == r_act || (g_act
        == ACT_READ_CREDENTIALS && r_act == ACT_READ) || (g_act == ACT_LIST_CREDENTIALS && r_act
        == ACT_LIST))
}

/// Returns `true` when the granted scope (`g_res`, `g_act`) covers the
/// required scope (`r_res`, `r_act`). Code 0 is the wildcard.
pub fn scope_grants(g_res: u8, g_act: u8, r_res: u8, r_act: u8) -> (r: bool)
    ensures
        r == spec_scope_grants(g_res, g_act, r_res, r_act),
{
    (g_res == SCOPE_ANY || g_res == r_res) && (g_act == SCOPE_ANY || g_act == r_act || (g_act
        == ACT_READ_CREDENTIALS && r_act == ACT_READ) || (g_act == ACT_LIST_CREDENTIALS && r_act
        == ACT_LIST))
}

/// A scope for one resource never opens another resource.
proof fn lemma_scope_stays_in_its_resource(g_res: u8, g_act: u8, r_res: u8, r_act: u8)
    requires
        spec_scope_grants(g_res, g_act, r_res, r_act),
    ensures
        g_res == SCOPE_ANY || g_res == r_res,
{
}

/// Only a credentials scope (or the wildcard) shows credentials: a plain
/// `read` or `list` scope never does.
proof fn lemma_credentials_need_a_credentials_scope(g_res: u8, g_act: u8, r_res: u8, r_act: u8)
    requires
        r_act == ACT_READ_CREDENTIALS || r_act == ACT_LIST_CREDENTIALS,
        spec_scope_grants(g_res, g_act, r_res, r_act),
    ensures
        g_act == SCOPE_ANY || g_act == r_act,
{
}

/// Only full access (`environment:*`) covers a full-access requirement,
/// for example the management of API keys.
proof fn lemma_only_full_access_covers_full_access(g_res: u8, g_act: u8)
    requires
        spec_scope_grants(g_res, g_act, SCOPE_ANY, SCOPE_ANY),
    ensures
        g_res == SCOPE_ANY && g_act == SCOPE_ANY,
{
}

/// Full access covers each scope.
proof fn lemma_full_access_covers_all(r_res: u8, r_act: u8)
    ensures
        spec_scope_grants(SCOPE_ANY, SCOPE_ANY, r_res, r_act),
{
}

/// The relation is transitive: a key never gets more by a chain of covers.
proof fn lemma_scope_grants_is_transitive(a_r: u8, a_a: u8, b_r: u8, b_a: u8, c_r: u8, c_a: u8)
    requires
        spec_scope_grants(a_r, a_a, b_r, b_a),
        spec_scope_grants(b_r, b_a, c_r, c_a),
        b_a != SCOPE_ANY || a_a == SCOPE_ANY,
        b_r != SCOPE_ANY || a_r == SCOPE_ANY,
    ensures
        spec_scope_grants(a_r, a_a, c_r, c_a),
{
}

// --------------------------------------------------------------------- grants

/// The verdict of a grant check: the call goes through.
pub const GRANT_ALLOW: u8 = 0;
/// The grant, or a grant that it was narrowed from, is revoked.
pub const GRANT_REVOKED: u8 = 1;
/// The grant is past its expiry.
pub const GRANT_EXPIRED: u8 = 2;
/// The connection belongs to another end user.
pub const GRANT_OTHER_END_USER: u8 = 3;
/// The grant does not list the integration.
pub const GRANT_NO_INTEGRATION: u8 = 4;
/// The grant allows reads only, and the call can change something.
pub const GRANT_READ_ONLY: u8 = 5;
/// The grant has used all of its calls.
pub const GRANT_EXHAUSTED: u8 = 6;

/// Spec: a grant allows a call when it is not revoked, it has not expired,
/// the connection belongs to the end user of the grant, the grant lists
/// the integration, it has write access when the call needs it, and it has
/// calls left. Each other case is a refusal.
pub open spec fn spec_grant_allows(
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    same_end_user: bool,
    has_integration: bool,
    may_write: bool,
    needs_write: bool,
) -> bool {
    !revoked && now < expires_at && same_end_user && has_integration && (may_write || !needs_write)
        && uses < max_uses
}

/// Checks one call against one grant and returns a `GRANT_*` verdict.
/// `same_end_user` compares the end user of the connection with the end
/// user of the grant. `needs_write` is true for each method other than
/// `GET`, `HEAD` and `OPTIONS`. A `max_uses` of `u64::MAX` is no limit in
/// practice.
pub fn grant_check(
    revoked: bool,
    now_ms: u64,
    expires_at_ms: u64,
    uses: u64,
    max_uses: u64,
    same_end_user: bool,
    has_integration: bool,
    may_write: bool,
    needs_write: bool,
) -> (r: u8)
    ensures
        (r == GRANT_ALLOW) == spec_grant_allows(
            revoked,
            now_ms as int,
            expires_at_ms as int,
            uses as int,
            max_uses as int,
            same_end_user,
            has_integration,
            may_write,
            needs_write,
        ),
        r <= GRANT_EXHAUSTED,
        revoked ==> r == GRANT_REVOKED,
        !same_end_user && r != GRANT_REVOKED && r != GRANT_EXPIRED ==> r == GRANT_OTHER_END_USER,
{
    if revoked {
        GRANT_REVOKED
    } else if now_ms >= expires_at_ms {
        GRANT_EXPIRED
    } else if !same_end_user {
        GRANT_OTHER_END_USER
    } else if !has_integration {
        GRANT_NO_INTEGRATION
    } else if needs_write && !may_write {
        GRANT_READ_ONLY
    } else if uses >= max_uses {
        GRANT_EXHAUSTED
    } else {
        GRANT_ALLOW
    }
}

/// A connection of another end user is never reached, whatever the grant.
proof fn lemma_grant_never_reaches_another_end_user(
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    has_integration: bool,
    may_write: bool,
    needs_write: bool,
)
    ensures
        !spec_grant_allows(
            revoked,
            now,
            expires_at,
            uses,
            max_uses,
            false,
            has_integration,
            may_write,
            needs_write,
        ),
{
}

/// No integration in the grant gives no access: deny by default.
proof fn lemma_grant_denies_by_default(
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    same_end_user: bool,
    may_write: bool,
    needs_write: bool,
)
    ensures
        !spec_grant_allows(
            revoked,
            now,
            expires_at,
            uses,
            max_uses,
            same_end_user,
            false,
            may_write,
            needs_write,
        ),
{
}

/// A read grant never allows a call that can change something.
proof fn lemma_read_grant_never_writes(
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    same_end_user: bool,
    has_integration: bool,
)
    ensures
        !spec_grant_allows(
            revoked,
            now,
            expires_at,
            uses,
            max_uses,
            same_end_user,
            has_integration,
            false,
            true,
        ),
{
}

/// Expiry is final: a grant that is past its expiry at `t1` is past it at
/// each later time.
proof fn lemma_grant_expiry_is_final(t1: int, t2: int, expires_at: int)
    requires
        t1 >= expires_at,
        t2 >= t1,
    ensures
        forall|r: bool, u: int, m: int, s: bool, h: bool, w: bool, n: bool|
            !spec_grant_allows(r, t2, expires_at, u, m, s, h, w, n),
{
}

/// The use count of a grant only goes up. So a grant that has used all of
/// its calls stays refused.
proof fn lemma_grant_exhaustion_is_final(u1: int, u2: int, max_uses: int)
    requires
        u1 >= max_uses,
        u2 >= u1,
    ensures
        forall|r: bool, t: int, e: int, s: bool, h: bool, w: bool, n: bool|
            !spec_grant_allows(r, t, e, u2, max_uses, s, h, w, n),
{
}

/// The ghost model of one grant. `integrations` maps the id of each
/// integration that the grant lists to its write access. `left` is the
/// number of calls that the grant has left.
pub ghost struct GrantModel {
    pub revoked: bool,
    pub expires_at: int,
    pub end_user: int,
    pub integrations: Map<int, bool>,
    pub left: int,
}

/// One call: the end user of its connection, its integration, and whether
/// it can change something.
pub ghost struct CallModel {
    pub end_user: int,
    pub integration: int,
    pub needs_write: bool,
}

/// Spec: `g` allows `c` at `now`.
pub open spec fn spec_model_allows(g: GrantModel, c: CallModel, now: int) -> bool {
    spec_grant_allows(
        g.revoked,
        now,
        g.expires_at,
        0,
        g.left,
        g.end_user == c.end_user,
        g.integrations.dom().contains(c.integration),
        g.integrations.dom().contains(c.integration) && g.integrations[c.integration],
        c.needs_write,
    )
}

/// The narrowed limits of a child grant: the earlier expiry, and no more
/// calls than the parent has left. Returns (expiry, calls).
pub fn grant_narrow_limits(
    parent_expires_at_ms: u64,
    parent_left: u64,
    asked_expires_at_ms: u64,
    asked_uses: u64,
) -> (r: (u64, u64))
    ensures
        r.0 as int == spec_min(parent_expires_at_ms as int, asked_expires_at_ms as int),
        r.1 as int == spec_min(parent_left as int, asked_uses as int),
{
    let expires_at_ms = if asked_expires_at_ms < parent_expires_at_ms {
        asked_expires_at_ms
    } else {
        parent_expires_at_ms
    };
    let uses = if asked_uses < parent_left {
        asked_uses
    } else {
        parent_left
    };
    (expires_at_ms, uses)
}

/// Spec: the integrations of a narrowed grant: the ones that both grants
/// list, with write access only when both have it.
pub open spec fn spec_narrow_integrations(p: Map<int, bool>, a: Map<int, bool>) -> Map<int, bool> {
    Map::new(p.dom().intersect(a.dom()), |k: int| p[k] && a[k])
}

/// Spec: the child grant that `asked` narrows from `parent`. The end user
/// stays.
pub open spec fn spec_narrow(parent: GrantModel, asked: GrantModel) -> GrantModel {
    GrantModel {
        revoked: parent.revoked || asked.revoked,
        expires_at: spec_min(parent.expires_at, asked.expires_at),
        end_user: parent.end_user,
        integrations: spec_narrow_integrations(parent.integrations, asked.integrations),
        left: spec_min(parent.left, asked.left),
    }
}

/// Attenuation: each call that a narrowed grant allows, its parent allows
/// too. A narrowing never widens authority.
proof fn lemma_narrowing_never_widens(parent: GrantModel, asked: GrantModel, c: CallModel, now: int)
    requires
        spec_model_allows(spec_narrow(parent, asked), c, now),
    ensures
        spec_model_allows(parent, c, now),
{
}

/// A narrowed grant never has more calls, a later expiry, another end user,
/// an integration or write access that its parent does not have.
proof fn lemma_narrowed_limits(parent: GrantModel, asked: GrantModel, k: int)
    ensures
        spec_narrow(parent, asked).left <= parent.left,
        spec_narrow(parent, asked).expires_at <= parent.expires_at,
        spec_narrow(parent, asked).end_user == parent.end_user,
        spec_narrow(parent, asked).integrations.dom().contains(k) ==> parent.integrations.dom().contains(k),
        spec_narrow(parent, asked).integrations.dom().contains(k) && spec_narrow(parent, asked).integrations[k] ==> parent.integrations[k],
{
}

/// Spec: a chain of grants, root first, allows a call when each grant of
/// the chain allows it. The proxy checks the whole chain at each call.
pub open spec fn spec_chain_allows(chain: Seq<GrantModel>, c: CallModel, now: int) -> bool {
    chain.len() > 0 && forall|i: int| 0 <= i < chain.len() ==> spec_model_allows(#[trigger] chain[i], c, now)
}

/// Revocation is final down the chain: when any grant of the chain is
/// revoked, the chain allows no call.
proof fn lemma_revoked_ancestor_stops_the_chain(chain: Seq<GrantModel>, i: int, c: CallModel, now: int)
    requires
        0 <= i < chain.len(),
        chain[i].revoked,
    ensures
        !spec_chain_allows(chain, c, now),
{
    assert(!spec_model_allows(chain[i], c, now));
}

/// A chain never allows more than its root.
proof fn lemma_chain_allows_only_what_the_root_allows(chain: Seq<GrantModel>, c: CallModel, now: int)
    requires
        spec_chain_allows(chain, c, now),
    ensures
        spec_model_allows(chain[0], c, now),
{
}

fn main() {
}

// ------------------------------------------------------------ JWT assertions

/// The verdict of an assertion check: the assertion is good.
pub const ASSERTION_ACCEPT: u8 = 0;
/// The issuer is not trusted, or the type, the key or the signature is
/// wrong.
pub const ASSERTION_UNTRUSTED: u8 = 1;
/// The audience is not this authorization server.
pub const ASSERTION_WRONG_AUDIENCE: u8 = 2;
/// The assertion names another client.
pub const ASSERTION_WRONG_CLIENT: u8 = 3;
/// The assertion is issued after `now`, by more than the clock skew.
pub const ASSERTION_NOT_YET_VALID: u8 = 4;
/// The assertion is at or past its expiry.
pub const ASSERTION_EXPIRED: u8 = 5;
/// The assertion lives longer than the limit, or expires before it is
/// issued.
pub const ASSERTION_TOO_LONG: u8 = 6;

/// Spec: a JWT assertion (an ID-JAG or a client assertion) is good. Each
/// condition is needed.
pub open spec fn spec_assertion_accepts(
    trusted: bool,
    audience_ok: bool,
    client_ok: bool,
    now: int,
    iat: int,
    exp: int,
    max_life: int,
    skew: int,
) -> bool {
    &&& trusted
    &&& audience_ok
    &&& client_ok
    &&& iat <= now + skew
    &&& now < exp
    &&& iat <= exp
    &&& exp - iat <= max_life
}

/// Checks one JWT assertion and returns an `ASSERTION_*` verdict.
pub fn assertion_check(
    trusted: bool,
    audience_ok: bool,
    client_ok: bool,
    now_ms: u64,
    iat_ms: u64,
    exp_ms: u64,
    max_life_ms: u64,
    skew_ms: u64,
) -> (r: u8)
    ensures
        (r == ASSERTION_ACCEPT) == spec_assertion_accepts(
            trusted,
            audience_ok,
            client_ok,
            now_ms as int,
            iat_ms as int,
            exp_ms as int,
            max_life_ms as int,
            skew_ms as int,
        ),
        r <= ASSERTION_TOO_LONG,
        !trusted ==> r == ASSERTION_UNTRUSTED,
{
    if !trusted {
        ASSERTION_UNTRUSTED
    } else if !audience_ok {
        ASSERTION_WRONG_AUDIENCE
    } else if !client_ok {
        ASSERTION_WRONG_CLIENT
    } else if iat_ms > now_ms && iat_ms - now_ms > skew_ms {
        ASSERTION_NOT_YET_VALID
    } else if now_ms >= exp_ms {
        ASSERTION_EXPIRED
    } else if exp_ms < iat_ms || exp_ms - iat_ms > max_life_ms {
        ASSERTION_TOO_LONG
    } else {
        ASSERTION_ACCEPT
    }
}

/// Deny by default: an assertion of an untrusted issuer, for another
/// audience or for another client is never accepted, whatever its times.
proof fn lemma_assertion_denies_by_default(
    trusted: bool,
    audience_ok: bool,
    client_ok: bool,
    now: int,
    iat: int,
    exp: int,
    max_life: int,
    skew: int,
)
    requires
        !trusted || !audience_ok || !client_ok,
    ensures
        !spec_assertion_accepts(trusted, audience_ok, client_ok, now, iat, exp, max_life, skew),
{
}

/// Expiry is final: once an assertion is not accepted because of its
/// expiry, no later time accepts it. So the store can drop a used `jti`
/// at `exp`: a replay after that time fails the expiry check.
proof fn lemma_assertion_expiry_is_final(
    t1: int,
    t2: int,
    iat: int,
    exp: int,
    max_life: int,
    skew: int,
)
    requires
        t1 >= exp,
        t2 >= t1,
    ensures
        !spec_assertion_accepts(true, true, true, t1, iat, exp, max_life, skew),
        !spec_assertion_accepts(true, true, true, t2, iat, exp, max_life, skew),
{
}

/// An accepted assertion is short: it expires before `now + skew +
/// max_life`. So a used `jti` stays in the store for a bounded time.
proof fn lemma_accepted_assertion_is_short(
    now: int,
    iat: int,
    exp: int,
    max_life: int,
    skew: int,
)
    requires
        spec_assertion_accepts(true, true, true, now, iat, exp, max_life, skew),
    ensures
        exp <= now + skew + max_life,
        now < exp,
{
}

// ------------------------------------------------------------- OCSF outcome

/// OCSF `status_id` Success.
pub const OCSF_SUCCESS: u8 = 1;
/// OCSF `status_id` Failure.
pub const OCSF_FAILURE: u8 = 2;
/// OCSF `severity_id` Informational.
pub const OCSF_INFORMATIONAL: u8 = 1;
/// OCSF `severity_id` Low.
pub const OCSF_LOW: u8 = 2;
/// OCSF `severity_id` Medium.
pub const OCSF_MEDIUM: u8 = 3;

/// Returns the OCSF `(status_id, severity_id)` of one grant call. A
/// refused call is never a Success: the audit cannot hide a denial.
pub fn ocsf_outcome(verdict: u8, has_status: bool, status: u16) -> (r: (u8, u8))
    ensures
        (r.0 == OCSF_SUCCESS) == spec_ocsf_success(verdict == GRANT_ALLOW, has_status, status as int),
        r.0 == OCSF_SUCCESS || r.0 == OCSF_FAILURE,
        verdict != GRANT_ALLOW ==> r.0 == OCSF_FAILURE && r.1 == OCSF_MEDIUM,
        r.0 == OCSF_SUCCESS ==> r.1 == OCSF_INFORMATIONAL,
{
    if verdict != GRANT_ALLOW {
        (OCSF_FAILURE, OCSF_MEDIUM)
    } else if has_status && status < 400 {
        (OCSF_SUCCESS, OCSF_INFORMATIONAL)
    } else {
        (OCSF_FAILURE, OCSF_LOW)
    }
}

/// Spec: the export reports a call as a Success.
pub open spec fn spec_ocsf_success(allowed: bool, has_status: bool, status: int) -> bool {
    allowed && has_status && status < 400
}

/// The audit cannot show a call to the connection of another end user as
/// a Success: `grant_check` refuses it, and `ocsf_outcome` maps each
/// refusal to a Failure.
proof fn lemma_other_end_user_is_never_a_success(
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    has_integration: bool,
    may_write: bool,
    needs_write: bool,
    has_status: bool,
    status: int,
)
    ensures
        !spec_ocsf_success(
            spec_grant_allows(
                revoked,
                now,
                expires_at,
                uses,
                max_uses,
                false,
                has_integration,
                may_write,
                needs_write,
            ),
            has_status,
            status,
        ),
{
}


// ---------------------------------------------------------------- read time

/// Shortest time between two writes of the read time (`last_fetched_at`)
/// of a connection: 60 seconds.
pub const READ_TIME_INTERVAL_MS: u64 = 60_000;

/// Spec: a read writes the read time when the row has none, when the stored
/// time is in the future, or when it is `interval` or more in the past.
pub open spec fn spec_read_time_due(now: int, has_last: bool, last: int, interval: int) -> bool {
    !has_last || now < last || now - last >= interval
}

/// Returns `true` when a read of a connection must write its read time.
pub fn read_time_due(now_ms: u64, has_last: bool, last_ms: u64, interval_ms: u64) -> (r: bool)
    ensures
        r == spec_read_time_due(now_ms as int, has_last, last_ms as int, interval_ms as int),
        !r ==> has_last && last_ms <= now_ms && now_ms - last_ms < interval_ms,
        !has_last ==> r,
{
    if !has_last || now_ms < last_ms {
        true
    } else {
        now_ms - last_ms >= interval_ms
    }
}

/// The stored read time is never more than `interval` older than a read:
/// a read that does not write sees a stored time in `[now - interval, now]`.
proof fn lemma_read_time_lag_is_bounded(now: int, has_last: bool, last: int, interval: int)
    requires
        !spec_read_time_due(now, has_last, last, interval),
    ensures
        has_last,
        now - interval < last <= now,
{
}

/// The first read of a connection always writes its read time.
proof fn lemma_first_read_writes(now: int, last: int, interval: int)
    ensures
        spec_read_time_due(now, false, last, interval),
{
}

/// With no interval, each read writes, as before the interval.
proof fn lemma_zero_interval_writes_each_read(now: int, has_last: bool, last: int)
    ensures
        spec_read_time_due(now, has_last, last, 0),
{
}

/// When a read writes at `t1`, each read in `(t1, t1 + interval)` does not
/// write, and the first read at `t1 + interval` or later writes again.
proof fn lemma_one_write_each_interval(t1: int, t2: int, interval: int)
    requires
        t1 <= t2,
    ensures
        spec_read_time_due(t2, true, t1, interval) == (t2 - t1 >= interval),
{
}

// ---------------------------------------------------------- pool check

/// The shortest idle time after which the Postgres pool checks a
/// connection with a query before it gives it out: 30 seconds.
pub const POOL_CHECK_IDLE_MS: u64 = 30_000;

/// Spec: the pool checks a connection when it was idle `limit` or longer.
pub open spec fn spec_pool_check_due(idle: int, limit: int) -> bool {
    idle >= limit
}

/// Returns `true` when the pool must check a connection before it gives
/// it out.
pub fn pool_check_due(idle_ms: u64, limit_ms: u64) -> (r: bool)
    ensures
        r == spec_pool_check_due(idle_ms as int, limit_ms as int),
        !r ==> idle_ms < limit_ms,
        limit_ms == 0 ==> r,
{
    idle_ms >= limit_ms
}

/// A connection that the pool gives out with no check was in use less than
/// `limit` ago.
proof fn lemma_skipped_check_means_recent_use(idle: int, limit: int)
    requires
        !spec_pool_check_due(idle, limit),
    ensures
        idle < limit,
{
}

/// With no limit, the pool checks each connection, as `Verified` does.
proof fn lemma_zero_limit_checks_each_checkout(idle: int)
    requires
        idle >= 0,
    ensures
        spec_pool_check_due(idle, 0),
{
}

/// Once a connection is due for a check, it stays due while it waits.
proof fn lemma_check_due_is_monotone(a: int, b: int, limit: int)
    requires
        a <= b,
        spec_pool_check_due(a, limit),
    ensures
        spec_pool_check_due(b, limit),
{
}

// ---------------------------------------------------------- call purpose

/// The grant asks for a goal and an intent, and the call has none.
pub const GRANT_NO_PURPOSE: u8 = 7;

/// Spec: the purpose of a call satisfies a grant.
pub open spec fn spec_purpose_ok(needs_purpose: bool, has_goal: bool, has_intent: bool) -> bool {
    !needs_purpose || (has_goal && has_intent)
}

/// Checks the purpose of one call against one grant (ADR 0023).
pub fn purpose_check(needs_purpose: bool, has_goal: bool, has_intent: bool) -> (r: u8)
    ensures
        (r == GRANT_ALLOW) == spec_purpose_ok(needs_purpose, has_goal, has_intent),
        r == GRANT_ALLOW || r == GRANT_NO_PURPOSE,
        !needs_purpose ==> r == GRANT_ALLOW,
{
    if needs_purpose && !(has_goal && has_intent) {
        GRANT_NO_PURPOSE
    } else {
        GRANT_ALLOW
    }
}

/// Returns the `require_purpose` flag of a narrowed grant.
pub fn grant_narrow_purpose(parent: bool, asked: bool) -> (r: bool)
    ensures
        parent ==> r,
        asked ==> r,
        r ==> parent || asked,
{
    parent || asked
}

/// A grant that requires a purpose never allows a call that lacks a goal
/// or an intent.
proof fn lemma_purpose_grant_refuses_a_bare_call(has_goal: bool, has_intent: bool)
    requires
        !(has_goal && has_intent),
    ensures
        !spec_purpose_ok(true, has_goal, has_intent),
{
}

/// A narrowed grant keeps the rule: whatever the child asks, each call that
/// the child allows has a goal and an intent when the parent requires them.
proof fn lemma_narrowed_grant_keeps_the_purpose_rule(
    parent: bool,
    asked: bool,
    has_goal: bool,
    has_intent: bool,
)
    requires
        parent,
        spec_purpose_ok(parent || asked, has_goal, has_intent),
    ensures
        has_goal && has_intent,
{
}

/// A refusal for a missing purpose is never an OCSF Success.
proof fn lemma_a_call_with_no_purpose_is_never_a_success(has_status: bool, status: int)
    ensures
        !spec_ocsf_success(GRANT_NO_PURPOSE == GRANT_ALLOW, has_status, status),
{
}

// ---------------------------------------------------------- call policy hook

/// The outside policy engine permits the call.
pub const PDP_PERMIT: u8 = 0;
/// The outside policy engine denies the call.
pub const PDP_DENY: u8 = 1;
/// The outside policy engine gave no decision.
pub const PDP_ERROR: u8 = 2;
/// The outside policy engine denies the call (ADR 0049).
pub const GRANT_POLICY_DENIED: u8 = 8;
/// The outside policy engine gave no decision (ADR 0049).
pub const GRANT_POLICY_UNAVAILABLE: u8 = 9;

/// Turns the outcome of the call policy hook into a `GRANT_*` verdict
/// (ADR 0049). The hook fails closed.
pub fn policy_hook_verdict(outcome: u8) -> (r: u8)
    ensures
        (r == GRANT_ALLOW) == (outcome == PDP_PERMIT),
        outcome == PDP_DENY ==> r == GRANT_POLICY_DENIED,
        outcome != PDP_PERMIT && outcome != PDP_DENY ==> r == GRANT_POLICY_UNAVAILABLE,
        r == GRANT_ALLOW || r == GRANT_POLICY_DENIED || r == GRANT_POLICY_UNAVAILABLE,
{
    if outcome == PDP_PERMIT {
        GRANT_ALLOW
    } else if outcome == PDP_DENY {
        GRANT_POLICY_DENIED
    } else {
        GRANT_POLICY_UNAVAILABLE
    }
}

/// The hook verdicts are refusals, distinct from each other and from each
/// grant verdict that comes before them, so the call log tells them apart.
proof fn lemma_hook_verdicts_are_new_refusals()
    ensures
        GRANT_POLICY_DENIED != GRANT_ALLOW,
        GRANT_POLICY_UNAVAILABLE != GRANT_ALLOW,
        GRANT_POLICY_DENIED != GRANT_POLICY_UNAVAILABLE,
        GRANT_POLICY_DENIED > GRANT_NO_PURPOSE,
        GRANT_POLICY_UNAVAILABLE > GRANT_NO_PURPOSE,
{
}

/// Spec: the hook lets a call through.
pub open spec fn spec_hook_allows(outcome: u8) -> bool {
    outcome == PDP_PERMIT
}

/// Spec: a grant call goes through the chain check, then the hook.
pub open spec fn spec_call_passes(chain_allows: bool, outcome: u8) -> bool {
    chain_allows && spec_hook_allows(outcome)
}

/// The hook only narrows. Each call that passes is one that the grant chain
/// allows, and a call with any outcome other than a permit never passes.
proof fn lemma_the_hook_only_narrows(chain_allows: bool, outcome: u8)
    ensures
        spec_call_passes(chain_allows, outcome) ==> chain_allows,
        outcome != PDP_PERMIT ==> !spec_call_passes(chain_allows, outcome),
        outcome == PDP_DENY ==> !spec_call_passes(chain_allows, outcome),
        outcome == PDP_ERROR ==> !spec_call_passes(chain_allows, outcome),
{
}

/// A refusal of the hook is never an OCSF Success.
proof fn lemma_a_hook_refusal_is_never_a_success(has_status: bool, status: int)
    ensures
        !spec_ocsf_success(GRANT_POLICY_DENIED == GRANT_ALLOW, has_status, status),
        !spec_ocsf_success(GRANT_POLICY_UNAVAILABLE == GRANT_ALLOW, has_status, status),
{
}

// ------------------------------------------------------------ WASM functions

/// Host capability of a WASM function: calls through the proxy.
pub const FN_CAP_PROXY: u8 = 1;
/// Host capability of a WASM function: saves and deletes records.
pub const FN_CAP_RECORDS: u8 = 2;
/// Host capability of a WASM function: reads and writes its checkpoint.
pub const FN_CAP_CHECKPOINT: u8 = 4;
/// Host capability of a WASM function: reads the connection metadata.
pub const FN_CAP_METADATA: u8 = 8;
/// The capabilities that a sync can hold.
pub const FN_SYNC_CAPS: u8 = 15;
/// The capabilities that an action can hold: the proxy and the metadata.
pub const FN_ACTION_CAPS: u8 = 9;

/// Returns the host capabilities that a WASM function gets (ADR 0032).
pub fn function_grants(is_sync: bool, declared: u8) -> (r: u8)
    ensures
        r & !declared == 0,
        !is_sync ==> r & (FN_CAP_RECORDS | FN_CAP_CHECKPOINT) == 0,
        is_sync ==> r == declared & FN_SYNC_CAPS,
        !is_sync ==> r == declared & FN_ACTION_CAPS,
{
    proof {
        assert((declared & 15u8) & !declared == 0) by (bit_vector);
        assert((declared & 9u8) & !declared == 0) by (bit_vector);
        assert((declared & 9u8) & (2u8 | 4u8) == 0) by (bit_vector);
    }
    if is_sync {
        declared & FN_SYNC_CAPS
    } else {
        declared & FN_ACTION_CAPS
    }
}

/// Returns `true` when `grants` holds the one capability `cap`.
pub fn function_may(grants: u8, cap: u8) -> (r: bool)
    ensures
        r ==> cap != 0,
        r ==> cap & !grants == 0,
        r <==> (cap != 0 && grants & cap == cap),
{
    proof {
        assert(grants & cap == cap ==> cap & !grants == 0) by (bit_vector);
    }
    cap != 0 && grants & cap == cap
}

/// An action never gets the record or the checkpoint capability, whatever
/// it asks for.
proof fn lemma_an_action_never_writes_records(declared: u8)
    ensures
        !(function_grants_spec(false, declared) & FN_CAP_RECORDS == FN_CAP_RECORDS),
        !(function_grants_spec(false, declared) & FN_CAP_CHECKPOINT == FN_CAP_CHECKPOINT),
{
    assert((declared & 9u8) & 2u8 != 2u8) by (bit_vector);
    assert((declared & 9u8) & 4u8 != 4u8) by (bit_vector);
}

/// `function_grants` as a spec.
pub open spec fn function_grants_spec(is_sync: bool, declared: u8) -> u8 {
    if is_sync {
        declared & FN_SYNC_CAPS
    } else {
        declared & FN_ACTION_CAPS
    }
}

// ------------------------------------------------------- connection health

/// Health state: no problem found.
pub const HEALTH_OK: u8 = 0;
/// Health state: no caller read the credentials for the idle time.
pub const HEALTH_IDLE: u8 = 1;
/// Health state: the stored token is expired, and a refresh can renew it.
/// The next read refreshes it.
pub const HEALTH_EXPIRED: u8 = 2;
/// Health state: a refresh failed, and no refresh worked after it.
pub const HEALTH_FAILING: u8 = 3;
/// Health state: the stored token is expired, and no refresh can renew it.
/// The end user must connect again.
pub const HEALTH_LAPSED: u8 = 4;
/// Health state: refresh stopped. The end user must connect again.
pub const HEALTH_EXHAUSTED: u8 = 5;

/// Spec: no bad fact about the connection is true.
pub open spec fn spec_healthy(exhausted: bool, attempts: int, expired: bool, idle: bool) -> bool {
    !exhausted && attempts == 0 && !expired && !idle
}

/// Returns the health state of one connection (ADR 0033).
pub fn connection_health(
    exhausted: bool,
    attempts: u32,
    expired: bool,
    refreshable: bool,
    idle: bool,
) -> (r: u8)
    ensures
        r <= HEALTH_EXHAUSTED,
        (r == HEALTH_OK) == spec_healthy(exhausted, attempts as int, expired, idle),
        (r == HEALTH_EXHAUSTED) == exhausted,
        (r == HEALTH_LAPSED) == (!exhausted && expired && !refreshable),
        (r == HEALTH_FAILING) == (!exhausted && !(expired && !refreshable) && attempts > 0),
        r == HEALTH_EXPIRED ==> expired && refreshable,
        r == HEALTH_IDLE ==> idle,
{
    if exhausted {
        HEALTH_EXHAUSTED
    } else if expired && !refreshable {
        HEALTH_LAPSED
    } else if attempts > 0 {
        HEALTH_FAILING
    } else if expired {
        HEALTH_EXPIRED
    } else if idle {
        HEALTH_IDLE
    } else {
        HEALTH_OK
    }
}

/// Returns the number of more days with a failed refresh that make a
/// connection exhausted.
pub fn failure_days_left(attempts: u32, max_days: u32) -> (r: u32)
    ensures
        r <= max_days,
        (r == 0) == (attempts >= max_days),
        attempts < max_days ==> r + attempts == max_days,
{
    if attempts >= max_days {
        0
    } else {
        max_days - attempts
    }
}

/// Spec: the days left before a connection is exhausted.
pub open spec fn spec_days_left(attempts: int, max_days: int) -> int {
    if attempts >= max_days {
        0
    } else {
        max_days - attempts
    }
}

/// The days left agree with the failure count: the failure that
/// `record_failure` marks exhausted leaves zero days, and a failure that it
/// does not mark exhausted leaves at least one day.
proof fn lemma_days_left_agree_with_record_failure(
    attempts: u32,
    last_failure_day: Option<u64>,
    today: u64,
    max_days: u32,
)
    ensures
        ({
            let next = spec_failure_count(attempts as int, last_failure_day, today as int);
            (next >= max_days) == (spec_days_left(next, max_days as int) == 0)
        }),
{
}

/// A failing connection with `k` days left is not exhausted after fewer
/// than `k` more days with a failed refresh: each day adds at most one.
proof fn lemma_failing_stays_out_of_exhausted_for_days_left(attempts: u32, max_days: u32, more: int)
    requires
        attempts < max_days,
        0 <= more < max_days - attempts,
    ensures
        attempts + more < max_days,
{
}

/// A connection with a failed refresh is never shown as healthy, also when
/// its token is valid and a caller read it a short time ago.
proof fn lemma_a_failed_refresh_is_never_healthy(attempts: int, expired: bool, idle: bool)
    requires
        attempts > 0,
    ensures
        !spec_healthy(false, attempts, expired, idle),
{
}

// ------------------------------------------------------- connection check

/// Check verdict: no call went out. The catalog has no check.
pub const CHECK_UNSUPPORTED: u8 = 0;
/// Check verdict: the provider refused the credentials on each call (401).
pub const CHECK_REJECTED: u8 = 1;
/// Check verdict: each call got 401 or 403, and at least one got 403. The
/// credentials are dead, or they lack a permission.
pub const CHECK_FORBIDDEN: u8 = 2;
/// Check verdict: a call got no clear reply, so nothing is known.
pub const CHECK_UNKNOWN: u8 = 3;
/// Check verdict: the provider accepted the credentials (2xx).
pub const CHECK_ACCEPTED: u8 = 4;

/// Spec: the verdict of one reply.
pub open spec fn spec_check_seen(status: u16) -> u8 {
    if 200 <= status < 300 {
        CHECK_ACCEPTED
    } else if status == 401 {
        CHECK_REJECTED
    } else if status == 403 {
        CHECK_FORBIDDEN
    } else {
        CHECK_UNKNOWN
    }
}

/// Spec: the larger verdict wins.
pub open spec fn spec_check_verdict(so_far: u8, status: u16) -> u8 {
    if spec_check_seen(status) > so_far {
        spec_check_seen(status)
    } else {
        so_far
    }
}

/// Adds the reply of one check call to the verdict on the credentials of a
/// connection (ADR 0062).
pub fn check_verdict(so_far: u8, status: u16) -> (r: u8)
    ensures
        r == spec_check_verdict(so_far, status),
        r >= so_far,
{
    let seen = if status >= 200 && status < 300 {
        CHECK_ACCEPTED
    } else if status == 401 {
        CHECK_REJECTED
    } else if status == 403 {
        CHECK_FORBIDDEN
    } else {
        CHECK_UNKNOWN
    };
    if seen > so_far {
        seen
    } else {
        so_far
    }
}

/// Spec: the verdict of a list of replies, in order.
pub open spec fn spec_check_all(replies: Seq<u16>) -> u8
    decreases replies.len(),
{
    if replies.len() == 0 {
        CHECK_UNSUPPORTED
    } else {
        spec_check_verdict(spec_check_all(replies.drop_last()), replies.last())
    }
}

/// The verdict is at least the verdict of each reply, and it is the
/// verdict of one of them.
proof fn lemma_check_is_the_largest_reply(replies: Seq<u16>)
    ensures
        spec_check_all(replies) <= CHECK_ACCEPTED,
        forall|i: int|
            0 <= i < replies.len() ==> #[trigger] spec_check_seen(replies[i]) <= spec_check_all(
                replies,
            ),
        replies.len() > 0 ==> exists|i: int|
            0 <= i < replies.len() && #[trigger] spec_check_seen(replies[i]) == spec_check_all(
                replies,
            ),
    decreases replies.len(),
{
    if replies.len() > 0 {
        let before = replies.drop_last();
        let last = replies.len() - 1;
        lemma_check_is_the_largest_reply(before);
        assert forall|i: int| 0 <= i < replies.len() implies #[trigger] spec_check_seen(replies[i])
            <= spec_check_all(replies) by {
            if i < last {
                assert(before[i] == replies[i]);
                assert(spec_check_seen(before[i]) <= spec_check_all(before));
            }
        }
        if spec_check_seen(replies.last()) > spec_check_all(before) {
            assert(spec_check_seen(replies[last]) == spec_check_all(replies));
        } else {
            assert(before.len() > 0);
            let i = choose|i: int|
                0 <= i < before.len() && #[trigger] spec_check_seen(before[i]) == spec_check_all(
                    before,
                );
            assert(spec_check_seen(replies[i]) == spec_check_all(replies));
        }
    }
}

/// The verdict is "rejected" exactly when there is a reply and each reply
/// is 401. A call with no reply, a 429 or a 5xx never gives it.
proof fn lemma_check_rejects_only_on_each_401(replies: Seq<u16>)
    ensures
        (spec_check_all(replies) == CHECK_REJECTED) == (replies.len() > 0 && forall|i: int|
            0 <= i < replies.len() ==> #[trigger] replies[i] == 401),
{
    lemma_check_is_the_largest_reply(replies);
    if spec_check_all(replies) == CHECK_REJECTED {
        assert forall|i: int| 0 <= i < replies.len() implies #[trigger] replies[i] == 401 by {
            assert(spec_check_seen(replies[i]) <= CHECK_REJECTED);
        }
    }
}

/// The verdict is "accepted" exactly when one reply is 2xx.
proof fn lemma_check_accepts_exactly_on_a_2xx(replies: Seq<u16>)
    ensures
        (spec_check_all(replies) == CHECK_ACCEPTED) == (exists|i: int|
            0 <= i < replies.len() && 200 <= #[trigger] replies[i] < 300),
{
    lemma_check_is_the_largest_reply(replies);
    if spec_check_all(replies) == CHECK_ACCEPTED {
        let i = choose|i: int|
            0 <= i < replies.len() && #[trigger] spec_check_seen(replies[i]) == spec_check_all(
                replies,
            );
        assert(200 <= replies[i] < 300);
    }
    if exists|i: int| 0 <= i < replies.len() && 200 <= #[trigger] replies[i] < 300 {
        let i = choose|i: int| 0 <= i < replies.len() && 200 <= #[trigger] replies[i] < 300;
        assert(spec_check_seen(replies[i]) <= spec_check_all(replies));
    }
}

// ---------------------------------------------------------------- grant fit

/// Grant fit: no past call used the integration. Remove it.
pub const FIT_DROP: u8 = 0;
/// Grant fit: past calls used the integration, but no allowed call wrote.
/// Keep it read only.
pub const FIT_READ: u8 = 1;
/// Grant fit: an allowed call wrote. Keep write access.
pub const FIT_WRITE: u8 = 2;

/// Spec: the narrowest access for one integration of a grant.
pub open spec fn spec_grant_fit(may_write: bool, calls: int, writes: int) -> u8 {
    if calls == 0 && writes == 0 {
        FIT_DROP
    } else if may_write && writes > 0 {
        FIT_WRITE
    } else {
        FIT_READ
    }
}

/// Returns the narrowest access for one integration of a grant from its
/// past calls (ADR 0038).
pub fn grant_fit(may_write: bool, calls: u64, writes: u64) -> (r: u8)
    ensures
        r == spec_grant_fit(may_write, calls as int, writes as int),
        r <= FIT_WRITE,
        r == FIT_WRITE ==> may_write,
        (r == FIT_DROP) == (calls == 0 && writes == 0),
        may_write && writes > 0 ==> r == FIT_WRITE,
{
    if calls == 0 && writes == 0 {
        FIT_DROP
    } else if may_write && writes > 0 {
        FIT_WRITE
    } else {
        FIT_READ
    }
}

/// The fit keeps each past call: when the grant allowed a call, and the
/// counts include it, a grant with the fitted access allows the same call.
proof fn lemma_fit_keeps_each_allowed_call(
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    same_end_user: bool,
    may_write: bool,
    needs_write: bool,
    calls: int,
    writes: int,
)
    requires
        spec_grant_allows(
            revoked,
            now,
            expires_at,
            uses,
            max_uses,
            same_end_user,
            true,
            may_write,
            needs_write,
        ),
        calls >= 1,
        writes >= 0,
        needs_write ==> writes >= 1,
    ensures
        ({
            let f = spec_grant_fit(may_write, calls, writes);
            spec_grant_allows(
                revoked,
                now,
                expires_at,
                uses,
                max_uses,
                same_end_user,
                f != FIT_DROP,
                f == FIT_WRITE,
                needs_write,
            )
        }),
{
}

/// The fit never widens: a grant with the fitted access refuses each call
/// that the grant refuses, whatever the counts are.
proof fn lemma_fit_never_widens(
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    same_end_user: bool,
    has_integration: bool,
    may_write: bool,
    needs_write: bool,
    calls: int,
    writes: int,
)
    requires
        !spec_grant_allows(
            revoked,
            now,
            expires_at,
            uses,
            max_uses,
            same_end_user,
            has_integration,
            may_write,
            needs_write,
        ),
    ensures
        ({
            let f = spec_grant_fit(may_write, calls, writes);
            !spec_grant_allows(
                revoked,
                now,
                expires_at,
                uses,
                max_uses,
                same_end_user,
                has_integration && f != FIT_DROP,
                f == FIT_WRITE,
                needs_write,
            )
        }),
{
}

// ------------------------------------------------------------ finer grants

/// The grant does not allow the HTTP method of the call (ADR 0047).
pub const GRANT_METHOD: u8 = 10;
/// No path pattern of the grant matches the path of the call (ADR 0047).
pub const GRANT_PATH: u8 = 11;
/// The grant does not name the tool of the call (ADR 0047).
pub const GRANT_TOOL: u8 = 12;
/// The grant has used all of the calls of its rate window (ADR 0047).
pub const GRANT_RATE_LIMITED: u8 = 13;

/// Method bit: `GET`.
pub const METHOD_GET: u16 = 1;
/// Method bit: `HEAD`.
pub const METHOD_HEAD: u16 = 2;
/// Method bit: `OPTIONS`.
pub const METHOD_OPTIONS: u16 = 4;
/// Method bit: `POST`.
pub const METHOD_POST: u16 = 8;
/// Method bit: `PUT`.
pub const METHOD_PUT: u16 = 16;
/// Method bit: `PATCH`.
pub const METHOD_PATCH: u16 = 32;
/// Method bit: `DELETE`.
pub const METHOD_DELETE: u16 = 64;
/// Method bit: each other method.
pub const METHOD_OTHER: u16 = 128;
/// The method mask of a grant with no method list.
pub const METHODS_ANY: u16 = 255;
/// The method mask of the methods that only read.
pub const METHODS_READ: u16 = 7;

/// Spec: one integration allows the method and the path of a call.
pub open spec fn spec_detail_allows(methods: u16, method: u16, path_ok: bool) -> bool {
    method != 0 && methods & method == method && path_ok
}

/// Checks the method and the path of one call against one integration of
/// a grant (ADR 0047).
pub fn grant_detail_check(methods: u16, method: u16, path_ok: bool) -> (r: u8)
    ensures
        (r == GRANT_ALLOW) == spec_detail_allows(methods, method, path_ok),
        r == GRANT_ALLOW || r == GRANT_METHOD || r == GRANT_PATH,
        r == GRANT_ALLOW ==> method & !methods == 0,
{
    proof {
        assert(methods & method == method ==> method & !methods == 0) by (bit_vector);
    }
    if method == 0 || methods & method != method {
        GRANT_METHOD
    } else if !path_ok {
        GRANT_PATH
    } else {
        GRANT_ALLOW
    }
}

/// Spec: the method mask of a narrowed integration.
pub open spec fn spec_narrow_methods(parent: u16, asked: u16, write: bool) -> u16 {
    if write {
        parent & asked
    } else {
        parent & asked & METHODS_READ
    }
}

/// Returns the method mask of a narrowed integration (ADR 0047).
pub fn grant_narrow_methods(parent: u16, asked: u16, write: bool) -> (r: u16)
    ensures
        r == spec_narrow_methods(parent, asked, write),
        r & !parent == 0,
        r & !asked == 0,
        !write ==> r & !METHODS_READ == 0,
{
    proof {
        assert((parent & asked) & !parent == 0) by (bit_vector);
        assert((parent & asked) & !asked == 0) by (bit_vector);
        assert((parent & asked & 7u16) & !parent == 0) by (bit_vector);
        assert((parent & asked & 7u16) & !asked == 0) by (bit_vector);
        assert((parent & asked & 7u16) & !7u16 == 0) by (bit_vector);
    }
    if write {
        parent & asked
    } else {
        parent & asked & METHODS_READ
    }
}

/// A narrowed method mask never widens: each call that the narrowed
/// integration allows, the parent integration allows too.
proof fn lemma_narrowed_methods_never_widen(
    parent: u16,
    asked: u16,
    write: bool,
    method: u16,
    path_ok: bool,
)
    requires
        spec_detail_allows(spec_narrow_methods(parent, asked, write), method, path_ok),
    ensures
        spec_detail_allows(parent, method, path_ok),
        spec_detail_allows(asked, method, path_ok),
{
    assert((parent & asked) & method == method ==> parent & method == method) by (bit_vector);
    assert((parent & asked) & method == method ==> asked & method == method) by (bit_vector);
    assert((parent & asked & 7u16) & method == method ==> parent & method == method)
        by (bit_vector);
    assert((parent & asked & 7u16) & method == method ==> asked & method == method)
        by (bit_vector);
}

/// A narrowed read integration never allows a method that writes, whatever
/// methods the parent and the request name.
proof fn lemma_narrowed_read_never_writes(parent: u16, asked: u16, method: u16, path_ok: bool)
    requires
        spec_detail_allows(spec_narrow_methods(parent, asked, false), method, path_ok),
    ensures
        method & !METHODS_READ == 0,
{
    assert((parent & asked & 7u16) & !7u16 == 0) by (bit_vector);
    lemma_read_methods_never_write(spec_narrow_methods(parent, asked, false), method, path_ok);
}

/// A method mask of reads only never allows a method that writes.
proof fn lemma_read_methods_never_write(methods: u16, method: u16, path_ok: bool)
    requires
        methods & !7u16 == 0,
        spec_detail_allows(methods, method, path_ok),
    ensures
        method & !7u16 == 0,
{
    assert(methods & !7u16 == 0 && methods & method == method ==> method & !7u16 == 0) by (bit_vector);
}

/// Path pattern segment: `*`, one segment of any text.
pub const SEG_ONE: u128 = 0;
/// Path pattern segment: `**`, the rest of the path.
pub const SEG_REST: u128 = 1;

/// Spec: the pattern `pat` matches the path `path` from segment `i` on.
pub open spec fn spec_glob_matches_from(pat: Seq<u128>, path: Seq<u128>, i: int) -> bool
    decreases pat.len() - i,
{
    if i < 0 || i >= pat.len() {
        i == path.len()
    } else if pat[i] == SEG_REST {
        true
    } else if i >= path.len() {
        false
    } else if pat[i] != SEG_ONE && pat[i] != path[i] {
        false
    } else {
        spec_glob_matches_from(pat, path, i + 1)
    }
}

/// Returns `true` when the path pattern matches the path (ADR 0047).
pub fn path_glob_matches(pattern: &[u128], path: &[u128]) -> (r: bool)
    ensures
        r == spec_glob_matches_from(pattern@, path@, 0),
{
    let mut i: usize = 0;
    while i < pattern.len()
        invariant
            0 <= i <= pattern.len(),
            i <= path.len(),
            spec_glob_matches_from(pattern@, path@, 0) == spec_glob_matches_from(
                pattern@,
                path@,
                i as int,
            ),
        decreases pattern.len() - i,
    {
        let p = pattern[i];
        if p == SEG_REST {
            return true;
        }
        if i >= path.len() {
            return false;
        }
        if p != SEG_ONE && p != path[i] {
            return false;
        }
        i += 1;
    }
    i == path.len()
}

/// Spec: the pattern `q` covers the pattern `p` from segment `i` on.
pub open spec fn spec_glob_covers_from(q: Seq<u128>, p: Seq<u128>, i: int) -> bool
    decreases q.len() - i,
{
    if i < 0 || i >= q.len() {
        i == p.len()
    } else if q[i] == SEG_REST {
        true
    } else if i >= p.len() {
        false
    } else if p[i] == SEG_REST {
        false
    } else if q[i] != SEG_ONE && q[i] != p[i] {
        false
    } else {
        spec_glob_covers_from(q, p, i + 1)
    }
}

/// Returns `true` when the pattern `parent` covers the pattern `child`
/// (ADR 0047).
pub fn path_glob_covers(parent: &[u128], child: &[u128]) -> (r: bool)
    ensures
        r == spec_glob_covers_from(parent@, child@, 0),
{
    let mut i: usize = 0;
    while i < parent.len()
        invariant
            0 <= i <= parent.len(),
            i <= child.len(),
            spec_glob_covers_from(parent@, child@, 0) == spec_glob_covers_from(
                parent@,
                child@,
                i as int,
            ),
        decreases parent.len() - i,
    {
        let q = parent[i];
        if q == SEG_REST {
            return true;
        }
        if i >= child.len() {
            return false;
        }
        let p = child[i];
        if p == SEG_REST {
            return false;
        }
        if q != SEG_ONE && q != p {
            return false;
        }
        i += 1;
    }
    i == child.len()
}

/// The cover is sound: when `q` covers `p`, `q` matches each path that
/// `p` matches.
proof fn lemma_glob_cover_is_sound(q: Seq<u128>, p: Seq<u128>, s: Seq<u128>, i: int)
    requires
        0 <= i,
        spec_glob_covers_from(q, p, i),
        spec_glob_matches_from(p, s, i),
    ensures
        spec_glob_matches_from(q, s, i),
    decreases q.len() - i,
{
    if i < q.len() && q[i] != SEG_REST {
        lemma_glob_cover_is_sound(q, p, s, i + 1);
    }
}

/// Spec: the join of two pattern segments.
pub open spec fn spec_seg_join(a: u128, b: u128) -> u128 {
    if a == b {
        a
    } else if a == SEG_REST || b == SEG_REST {
        SEG_REST
    } else {
        SEG_ONE
    }
}

/// The join of two pattern segments (ADR 0055).
pub fn path_seg_join(a: u128, b: u128) -> (r: u128)
    ensures
        r == spec_seg_join(a, b),
{
    if a == b {
        a
    } else if a == SEG_REST || b == SEG_REST {
        SEG_REST
    } else {
        SEG_ONE
    }
}

/// Spec: the join of two patterns of the same length, segment by segment.
pub open spec fn spec_glob_join(a: Seq<u128>, b: Seq<u128>) -> Seq<u128> {
    Seq::new(a.len(), |i: int| spec_seg_join(a[i], b[i]))
}

/// The join of two patterns covers both.
proof fn lemma_glob_join_covers_both(a: Seq<u128>, b: Seq<u128>, i: int)
    requires
        a.len() == b.len(),
        0 <= i <= a.len(),
    ensures
        spec_glob_covers_from(spec_glob_join(a, b), a, i),
        spec_glob_covers_from(spec_glob_join(a, b), b, i),
    decreases a.len() - i,
{
    if i < a.len() {
        lemma_glob_join_covers_both(a, b, i + 1);
    }
}

/// The path fit loses no call: the join of two patterns matches each path
/// that one of the two matches.
proof fn lemma_glob_join_keeps_each_path(a: Seq<u128>, b: Seq<u128>, s: Seq<u128>)
    requires
        a.len() == b.len(),
        spec_glob_matches_from(a, s, 0) || spec_glob_matches_from(b, s, 0),
    ensures
        spec_glob_matches_from(spec_glob_join(a, b), s, 0),
{
    lemma_glob_join_covers_both(a, b, 0);
    if spec_glob_matches_from(a, s, 0) {
        lemma_glob_cover_is_sound(spec_glob_join(a, b), a, s, 0);
    } else {
        lemma_glob_cover_is_sound(spec_glob_join(a, b), b, s, 0);
    }
}

/// Spec: a list of path patterns allows the path `s`.
pub open spec fn spec_paths_allow(pats: Seq<Seq<u128>>, s: Seq<u128>) -> bool {
    exists|k: int| 0 <= k < pats.len() && #[trigger] spec_glob_matches_from(pats[k], s, 0)
}

/// Spec: a pattern of `parent` covers the pattern `c`.
pub open spec fn spec_has_cover(parent: Seq<Seq<u128>>, c: Seq<u128>) -> bool {
    exists|k: int| 0 <= k < parent.len() && #[trigger] spec_glob_covers_from(parent[k], c, 0)
}

/// Spec: each pattern of `child` has a cover in `parent`.
pub open spec fn spec_paths_covered(parent: Seq<Seq<u128>>, child: Seq<Seq<u128>>) -> bool {
    forall|j: int| 0 <= j < child.len() ==> #[trigger] spec_has_cover(parent, child[j])
}

/// Narrowed path patterns never widen: when each child pattern has a
/// cover in the parent, the parent allows each path that the child allows.
proof fn lemma_narrowed_paths_never_widen(
    parent: Seq<Seq<u128>>,
    child: Seq<Seq<u128>>,
    s: Seq<u128>,
)
    requires
        spec_paths_covered(parent, child),
        spec_paths_allow(child, s),
    ensures
        spec_paths_allow(parent, s),
{
    let j = choose|j: int| 0 <= j < child.len() && #[trigger] spec_glob_matches_from(child[j], s, 0);
    assert(spec_has_cover(parent, child[j]));
    let k = choose|k: int|
        0 <= k < parent.len() && #[trigger] spec_glob_covers_from(parent[k], child[j], 0);
    lemma_glob_cover_is_sound(parent[k], child[j], s, 0);
    assert(spec_glob_matches_from(parent[k], s, 0));
}

/// Checks a tool call against one integration of a grant (ADR 0047).
pub fn tool_check(listed: bool) -> (r: u8)
    ensures
        (r == GRANT_ALLOW) == listed,
        r == GRANT_ALLOW || r == GRANT_TOOL,
{
    if listed {
        GRANT_ALLOW
    } else {
        GRANT_TOOL
    }
}

/// A narrowed tool list names only tools that both lists name. A grant
/// with no tool list names no tool, so it is the empty set here.
proof fn lemma_narrowed_tools_never_widen(parent: Set<int>, asked: Set<int>, t: int)
    requires
        parent.intersect(asked).contains(t),
    ensures
        parent.contains(t),
        asked.contains(t),
{
}

/// The least time that a call can be older than the start of a rate window
/// and still count in it: 60 seconds.
pub const RATE_CLOCK_SLACK_MS: u64 = 60_000;

/// Spec: a running window holds the call at `now`. A call that is older
/// than the start was overtaken, and the window holds it too. Only a call
/// that is older by more than a window and the slack is outside: the clock
/// went back.
pub open spec fn spec_window_open(now: int, has_window: bool, start: int, window: int) -> bool {
    has_window && now - start < window && (start - now <= window || start - now
        <= RATE_CLOCK_SLACK_MS)
}

/// Charges one call against a rate window, and returns `(allowed, start,
/// uses)` (ADR 0047).
pub fn rate_window_charge(
    now_ms: u64,
    has_window: bool,
    start_ms: u64,
    uses: u64,
    calls: u64,
    window_ms: u64,
) -> (r: (bool, u64, u64))
    ensures
        !r.0 ==> r.1 == start_ms && r.2 == uses,
        r.0 ==> 1 <= r.2 <= calls,
        r.0 ==> r.1 == start_ms || r.1 == now_ms,
        // An overtaken call never opens the window again.
        has_window && now_ms < start_ms && start_ms - now_ms <= RATE_CLOCK_SLACK_MS ==> r.1
            == start_ms && r.2 >= uses,
        spec_window_open(now_ms as int, has_window, start_ms as int, window_ms as int) && r.0
            ==> r.1 == start_ms && r.2 == uses + 1,
        spec_window_open(now_ms as int, has_window, start_ms as int, window_ms as int) && uses
            >= calls ==> !r.0,
        !spec_window_open(now_ms as int, has_window, start_ms as int, window_ms as int) ==> r.0
            == (calls > 0),
        !spec_window_open(now_ms as int, has_window, start_ms as int, window_ms as int) && r.0
            ==> r.1 == now_ms && r.2 == 1,
{
    let slack = if window_ms > RATE_CLOCK_SLACK_MS {
        window_ms
    } else {
        RATE_CLOCK_SLACK_MS
    };
    let ended = if now_ms < start_ms {
        start_ms - now_ms > slack
    } else {
        now_ms - start_ms >= window_ms
    };
    if !has_window || ended {
        if calls == 0 {
            (false, start_ms, uses)
        } else {
            (true, now_ms, 1)
        }
    } else if uses < calls {
        (true, start_ms, uses + 1)
    } else {
        (false, start_ms, uses)
    }
}

/// The window bound is an invariant: when a window holds no more than
/// `calls` uses, it holds no more after one more charge, allowed or not.
proof fn lemma_window_never_overfills(
    now_ms: u64,
    has_window: bool,
    start_ms: u64,
    uses: u64,
    calls: u64,
    window_ms: u64,
)
    requires
        has_window ==> uses <= calls,
    ensures
        ({
            let r = rate_window_charge_spec(now_ms, has_window, start_ms, uses, calls, window_ms);
            (r.0 || has_window) ==> r.2 <= calls
        }),
{
}

/// `rate_window_charge` as a spec.
pub open spec fn rate_window_charge_spec(
    now_ms: u64,
    has_window: bool,
    start_ms: u64,
    uses: u64,
    calls: u64,
    window_ms: u64,
) -> (bool, u64, u64) {
    let slack = if window_ms > RATE_CLOCK_SLACK_MS {
        window_ms
    } else {
        RATE_CLOCK_SLACK_MS
    };
    let ended = if now_ms < start_ms {
        start_ms - now_ms > slack
    } else {
        now_ms - start_ms >= window_ms
    };
    if !has_window || ended {
        if calls == 0 {
            (false, start_ms, uses)
        } else {
            (true, now_ms, 1)
        }
    } else if uses < calls {
        (true, start_ms, (uses + 1) as u64)
    } else {
        (false, start_ms, uses)
    }
}

/// Returns the method mask that the fit of a grant suggests (ADR 0047).
pub fn grant_fit_methods(granted: u16, used: u16) -> (r: u16)
    ensures
        r == granted & used,
        r & !granted == 0,
        forall|m: u16| granted & m == m && used & m == m ==> #[trigger] (r & m) == m,
{
    proof {
        assert((granted & used) & !granted == 0) by (bit_vector);
        assert forall|m: u16| granted & m == m && used & m == m implies #[trigger] ((granted
            & used) & m) == m by {
            assert(granted & m == m && used & m == m ==> (granted & used) & m == m) by (bit_vector);
        }
    }
    granted & used
}

// ---------------------------------------------------------- grant standing

/// Spec: the standing of one grant for all calls: the first gate of
/// `grant_check` that does not look at the call.
pub open spec fn spec_grant_standing(
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
) -> u8 {
    if revoked {
        GRANT_REVOKED
    } else if now >= expires_at {
        GRANT_EXPIRED
    } else if uses >= max_uses {
        GRANT_EXHAUSTED
    } else {
        GRANT_ALLOW
    }
}

/// Returns the standing of one grant at `now_ms` (ADR 0039).
pub fn grant_standing(revoked: bool, now_ms: u64, expires_at_ms: u64, uses: u64, max_uses: u64) -> (r: u8)
    ensures
        r == spec_grant_standing(revoked, now_ms as int, expires_at_ms as int, uses as int, max_uses as int),
        r == GRANT_ALLOW || r == GRANT_REVOKED || r == GRANT_EXPIRED || r == GRANT_EXHAUSTED,
        (r == GRANT_ALLOW) == spec_grant_allows(
            revoked,
            now_ms as int,
            expires_at_ms as int,
            uses as int,
            max_uses as int,
            true,
            true,
            false,
            false,
        ),
{
    if revoked {
        GRANT_REVOKED
    } else if now_ms >= expires_at_ms {
        GRANT_EXPIRED
    } else if uses >= max_uses {
        GRANT_EXHAUSTED
    } else {
        GRANT_ALLOW
    }
}

/// A grant that does not stand refuses each call, whatever the call is.
proof fn lemma_standing_refusal_refuses_each_call(
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    same_end_user: bool,
    has_integration: bool,
    may_write: bool,
    needs_write: bool,
)
    requires
        spec_grant_standing(revoked, now, expires_at, uses, max_uses) != GRANT_ALLOW,
    ensures
        !spec_grant_allows(
            revoked,
            now,
            expires_at,
            uses,
            max_uses,
            same_end_user,
            has_integration,
            may_write,
            needs_write,
        ),
{
}

/// A grant that stands allows each call that its own list allows: a read
/// of a listed integration, or a write with write access, by its end user.
proof fn lemma_standing_allows_each_listed_call(
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    may_write: bool,
    needs_write: bool,
)
    requires
        spec_grant_standing(revoked, now, expires_at, uses, max_uses) == GRANT_ALLOW,
        may_write || !needs_write,
    ensures
        spec_grant_allows(revoked, now, expires_at, uses, max_uses, true, true, may_write, needs_write),
{
}

/// Spec: the standing of a chain of grant standings, root first: the
/// first that refuses, as the grant proxy checks the chain.
pub open spec fn spec_chain_standing(s: Seq<u8>) -> u8
    decreases s.len(),
{
    if s.len() == 0 {
        GRANT_ALLOW
    } else {
        let parent = spec_chain_standing(s.drop_last());
        if parent == GRANT_ALLOW {
            s.last()
        } else {
            parent
        }
    }
}

/// Returns the standing of a grant in its chain from the standing of its
/// parent chain and its own standing (ADR 0039).
pub fn grant_chain_standing(parent: u8, own: u8) -> (r: u8)
    ensures
        r == (if parent == GRANT_ALLOW { own } else { parent }),
        (r == GRANT_ALLOW) == (parent == GRANT_ALLOW && own == GRANT_ALLOW),
{
    if parent == GRANT_ALLOW {
        own
    } else {
        parent
    }
}

/// One step of the fold: the chain of a child is the chain of its parent
/// with the standing of the child at the end.
proof fn lemma_chain_standing_step(s: Seq<u8>, own: u8)
    ensures
        spec_chain_standing(s.push(own)) == (if spec_chain_standing(s) == GRANT_ALLOW {
            own
        } else {
            spec_chain_standing(s)
        }),
{
    assert(s.push(own).drop_last() =~= s);
}

/// A chain stands only when each of its grants stands. Thus the tree
/// never shows a grant as live under a parent that refuses each call.
proof fn lemma_chain_live_iff_each_live(s: Seq<u8>)
    ensures
        (spec_chain_standing(s) == GRANT_ALLOW) == (forall|i: int|
            0 <= i < s.len() ==> #[trigger] s[i] == GRANT_ALLOW),
    decreases s.len(),
{
    if s.len() > 0 {
        let d = s.drop_last();
        lemma_chain_live_iff_each_live(d);
        if spec_chain_standing(s) == GRANT_ALLOW {
            assert forall|i: int| 0 <= i < s.len() implies #[trigger] s[i] == GRANT_ALLOW by {
                if i < s.len() - 1 {
                    assert(s[i] == d[i]);
                }
            }
        } else if spec_chain_standing(d) != GRANT_ALLOW {
            let j = choose|j: int| 0 <= j < d.len() && #[trigger] d[j] != GRANT_ALLOW;
            assert(s[j] == d[j]);
        } else {
            assert(s[s.len() - 1] != GRANT_ALLOW);
        }
    }
}


// ------------------------------------------------------------ grant release

/// Spec: the holder of `holder` reaches the grant with the chain `chain`
/// (root first) when the chain holds the holder (ADR 0040).
pub open spec fn spec_release_reaches(chain: Seq<u128>, holder: u128) -> bool {
    chain.contains(holder)
}

/// Returns `true` when the holder of the grant `holder` can release the
/// grant whose chain is `target_chain` (ADR 0040).
pub fn grant_release_reaches(target_chain: &[u128], holder: u128) -> (r: bool)
    ensures
        r == spec_release_reaches(target_chain@, holder),
{
    let mut i: usize = 0;
    while i < target_chain.len()
        invariant
            0 <= i <= target_chain.len(),
            forall|j: int| 0 <= j < i ==> target_chain@[j] != holder,
        decreases target_chain.len() - i,
    {
        if target_chain[i] == holder {
            assert(target_chain@[i as int] == holder);
            return true;
        }
        i += 1;
    }
    false
}

/// A holder reaches its own grant and each grant narrowed from it: the
/// chain of such a grant is the chain of the holder and then more grants.
proof fn lemma_release_reaches_self_and_below(holder_chain: Seq<u128>, below: Seq<u128>)
    requires
        holder_chain.len() > 0,
    ensures
        spec_release_reaches(holder_chain + below, holder_chain.last()),
{
    let t = holder_chain + below;
    assert(t[holder_chain.len() - 1] == holder_chain.last());
}

/// A holder never reaches a grant above it: the chain of an ancestor is a
/// strict prefix of the chain of the holder, and a chain holds each id
/// one time only.
proof fn lemma_release_never_reaches_up(holder_chain: Seq<u128>, n: int)
    requires
        holder_chain.no_duplicates(),
        0 <= n < holder_chain.len(),
    ensures
        !spec_release_reaches(holder_chain.subrange(0, n), holder_chain.last()),
{
    let t = holder_chain.subrange(0, n);
    if t.contains(holder_chain.last()) {
        let j = choose|j: int| 0 <= j < t.len() && t[j] == holder_chain.last();
        assert(holder_chain[j] == holder_chain[holder_chain.len() - 1]);
    }
}

// ------------------------------------------------------------- grant runway

/// Spec: the span of a window, with a zero span as 1 ms.
pub open spec fn spec_span(span: int) -> int {
    if span == 0 { 1 } else { span }
}

/// Spec: the milliseconds until a grant with `left` calls left has no
/// calls left, at `charged` calls in `span` ms (ADR 0042). `u64::MAX`:
/// no end. A forecast that ends is at most `u64::MAX - 1`.
pub open spec fn spec_runway(left: int, charged: int, span: int) -> int {
    if left == 0 {
        0
    } else if left == u64::MAX as int || charged == 0 {
        u64::MAX as int
    } else {
        spec_min(left * spec_span(span) / charged, u64::MAX as int - 1)
    }
}

/// Returns the milliseconds until a grant has no calls left, at the rate
/// of a past window (ADR 0042).
pub fn grant_runway_ms(left: u64, charged: u64, span_ms: u64) -> (r: u64)
    ensures
        r as int == spec_runway(left as int, charged as int, span_ms as int),
{
    if left == 0 {
        0
    } else if left == u64::MAX || charged == 0 {
        u64::MAX
    } else {
        let span = if span_ms == 0 { 1 } else { span_ms };
        proof {
            lemma_mul_upper_bound(left as int, u64::MAX as int, span as int, u64::MAX as int);
            assert((u64::MAX as int) * (u64::MAX as int) <= u128::MAX as int) by (compute_only);
        }
        let t = (left as u128) * (span as u128) / (charged as u128);
        if t >= (u64::MAX as u128) {
            u64::MAX - 1
        } else {
            t as u64
        }
    }
}

/// The forecast never gives more time than the calls left buy: at the
/// window rate, the calls in the forecast time are at most the calls left.
proof fn lemma_runway_never_overstates(left: u64, charged: u64, span: u64)
    requires
        0 < left < u64::MAX,
        0 < charged,
    ensures
        spec_runway(left as int, charged as int, span as int) * (charged as int) <= (left as int)
            * spec_span(span as int),
{
    let x = (left as int) * spec_span(span as int);
    let c = charged as int;
    lemma_mul_inequality(0, left as int, spec_span(span as int));
    lemma_fundamental_div_mod(x, c);
    lemma_mod_pos_bound(x, c);
    assert((x / c) * c <= x) by (nonlinear_arith)
        requires
            x == c * (x / c) + (x % c),
            0 <= x % c,
    ;
    let r = spec_runway(left as int, charged as int, span as int);
    assert(r <= x / c);
    lemma_mul_inequality(r, x / c, c);
}

/// More calls left never give an earlier end.
proof fn lemma_runway_monotonic_in_calls_left(lo: u64, hi: u64, charged: u64, span: u64)
    requires
        lo <= hi,
    ensures
        spec_runway(lo as int, charged as int, span as int) <= spec_runway(
            hi as int,
            charged as int,
            span as int,
        ),
{
    let s = spec_span(span as int);
    if lo > 0 && hi < u64::MAX && charged > 0 {
        lemma_mul_inequality(lo as int, hi as int, s);
        lemma_div_is_ordered((lo as int) * s, (hi as int) * s, charged as int);
    } else if lo == 0 && hi > 0 && hi < u64::MAX && charged > 0 {
        lemma_mul_inequality(0, hi as int, s);
        lemma_div_pos_is_pos((hi as int) * s, charged as int);
    }
}

/// A faster rate never gives a later end.
proof fn lemma_runway_faster_rate_never_later(left: u64, slow: u64, fast: u64, span: u64)
    requires
        0 < slow <= fast,
    ensures
        spec_runway(left as int, fast as int, span as int) <= spec_runway(
            left as int,
            slow as int,
            span as int,
        ),
{
    if left > 0 && left < u64::MAX {
        let x = (left as int) * spec_span(span as int);
        lemma_mul_inequality(0, left as int, spec_span(span as int));
        lemma_div_is_ordered_by_denominator(x, slow as int, fast as int);
    }
}

/// A grant with no limit never runs out of calls, at any rate.
proof fn lemma_runway_no_limit_never_ends(charged: u64, span: u64)
    ensures
        spec_runway(u64::MAX as int, charged as int, span as int) == u64::MAX as int,
{
}

// ----------------------------------------------------------- grant approval

/// The approval mode of a grant: no call waits for a person.
pub const APPROVAL_NONE: u8 = 0;
/// The approval mode of a grant: each call that can change something waits
/// for a person.
pub const APPROVAL_WRITES: u8 = 1;
/// The approval mode of a grant: each call waits for a person.
pub const APPROVAL_ALL: u8 = 2;

/// The state of an approval request: nobody decided yet.
pub const APPROVAL_PENDING: u8 = 0;
/// The state of an approval request: a person approved the call.
pub const APPROVAL_APPROVED: u8 = 1;
/// The state of an approval request: a person denied the call.
pub const APPROVAL_DENIED: u8 = 2;

/// The precedent of an approval request: no person decided a like call.
pub const PRECEDENT_NEW: u8 = 0;
/// The precedent of an approval request: each decision on a like call was
/// an approval.
pub const PRECEDENT_APPROVED: u8 = 1;
/// The precedent of an approval request: a person denied a like call.
pub const PRECEDENT_DENIED: u8 = 2;
/// The precedent of an approval request: San Mateo did not read each
/// decision, and those that it read do not settle it.
pub const PRECEDENT_UNKNOWN: u8 = 3;

/// The verdict of a grant check: the call waits until a person approves it.
pub const GRANT_APPROVAL_PENDING: u8 = 14;
/// The verdict of a grant check: a person denied the call.
pub const GRANT_APPROVAL_DENIED: u8 = 15;
/// The verdict of a call that San Mateo refuses before the grant check: a
/// goal, an intent, a header or a body that it cannot take (ADR 0023).
pub const GRANT_INVALID_REQUEST: u8 = 16;

/// Spec: a grant with approval mode `mode` holds the call.
pub open spec fn spec_approval_needed(mode: u8, needs_write: bool) -> bool {
    mode >= APPROVAL_ALL || (mode == APPROVAL_WRITES && needs_write)
}

/// Returns `true` when a grant with approval mode `mode` holds a call until
/// a person approves it (ADR 0050).
pub fn approval_needed(mode: u8, needs_write: bool) -> (r: bool)
    ensures
        r == spec_approval_needed(mode, needs_write),
        mode >= APPROVAL_ALL ==> r,
        mode == APPROVAL_WRITES && needs_write ==> r,
        mode == APPROVAL_NONE ==> !r,
{
    mode >= APPROVAL_ALL || (mode == APPROVAL_WRITES && needs_write)
}

/// Returns the approval mode of a narrowed grant.
pub fn grant_narrow_approval(parent: u8, asked: u8) -> (r: u8)
    ensures
        r >= parent,
        r >= asked,
        r == parent || r == asked,
{
    if asked > parent { asked } else { parent }
}

/// Spec: an approval request can still decide a call.
pub open spec fn spec_approval_live(used: bool, now: int, expires_at: int) -> bool {
    !used && now < expires_at
}

/// Returns `true` when an approval request can still decide a call.
pub fn approval_live(used: bool, now_ms: u64, expires_at_ms: u64) -> (r: bool)
    ensures
        r == spec_approval_live(used, now_ms as int, expires_at_ms as int),
{
    !used && now_ms < expires_at_ms
}

/// Returns the earliest creation time of an approval request that can still
/// be live at `now_ms`.
pub fn approval_live_since(now_ms: u64, life_ms: u64) -> (r: u64)
    ensures
        r <= now_ms,
        now_ms >= life_ms ==> r == now_ms - life_ms,
        now_ms < life_ms ==> r == 0,
        // No live request is older: the list that starts at `r` has each
        // request that lives at most `life_ms`.
        forall|used: bool, created: int, expires_at: int|
            0 <= created && expires_at <= created + life_ms && #[trigger] spec_approval_live(
                used,
                now_ms as int,
                expires_at,
            ) ==> #[trigger] (created + 0) >= r,
{
    now_ms.saturating_sub(life_ms)
}

/// Spec: the approval step lets the call through.
pub open spec fn spec_approval_allows(needed: bool, live: bool, state: u8) -> bool {
    !needed || (live && state == APPROVAL_APPROVED)
}

/// Returns the `GRANT_*` verdict of the approval step of one call.
pub fn approval_check(needed: bool, live: bool, state: u8) -> (r: u8)
    ensures
        (r == GRANT_ALLOW) == spec_approval_allows(needed, live, state),
        r == GRANT_ALLOW || r == GRANT_APPROVAL_PENDING || r == GRANT_APPROVAL_DENIED,
        needed && live && state == APPROVAL_DENIED ==> r == GRANT_APPROVAL_DENIED,
{
    if !needed {
        GRANT_ALLOW
    } else if !live || state == APPROVAL_PENDING {
        GRANT_APPROVAL_PENDING
    } else if state == APPROVAL_APPROVED {
        GRANT_ALLOW
    } else {
        GRANT_APPROVAL_DENIED
    }
}

/// Spec: a person can still decide a request.
pub open spec fn spec_approval_decidable(state: u8, now: int, expires_at: int) -> bool {
    state == APPROVAL_PENDING && now < expires_at
}

/// Returns `true` when a person can still decide a request.
pub fn approval_decidable(state: u8, now_ms: u64, expires_at_ms: u64) -> (r: bool)
    ensures
        r == spec_approval_decidable(state, now_ms as int, expires_at_ms as int),
        state != APPROVAL_PENDING ==> !r,
{
    state == APPROVAL_PENDING && now_ms < expires_at_ms
}

/// A grant with approval mode `APPROVAL_ALL` holds each call, and a grant
/// with `APPROVAL_WRITES` holds each write.
proof fn lemma_approval_mode_holds_its_calls(needs_write: bool)
    ensures
        spec_approval_needed(APPROVAL_ALL, needs_write),
        spec_approval_needed(APPROVAL_WRITES, true),
        !spec_approval_needed(APPROVAL_NONE, needs_write),
{
}

/// A stricter mode holds each call that a weaker mode holds.
proof fn lemma_approval_mode_is_monotone(weak: u8, strict: u8, needs_write: bool)
    requires
        weak <= strict,
        spec_approval_needed(weak, needs_write),
    ensures
        spec_approval_needed(strict, needs_write),
{
}

/// A narrowed grant holds each call that its parent holds, whatever the
/// child asks.
proof fn lemma_narrowed_grant_keeps_the_approval_rule(parent: u8, asked: u8, needs_write: bool)
    requires
        spec_approval_needed(parent, needs_write),
    ensures
        spec_approval_needed(if asked > parent { asked } else { parent }, needs_write),
{
    let child = if asked > parent { asked } else { parent };
    lemma_approval_mode_is_monotone(parent, child, needs_write);
}

/// A held call goes through only with a live request that a person
/// approved. A pending request, a denial, a used approval and an approval
/// whose time ended never let it through.
proof fn lemma_a_held_call_needs_a_live_approval(
    used: bool,
    now: int,
    expires_at: int,
    state: u8,
)
    requires
        spec_approval_allows(true, spec_approval_live(used, now, expires_at), state),
    ensures
        !used,
        now < expires_at,
        state == APPROVAL_APPROVED,
{
}

/// One approval lets one call through: once the proxy marks it used, it
/// lets no other call through.
proof fn lemma_an_approval_is_used_once(now: int, expires_at: int, state: u8)
    ensures
        !spec_approval_allows(true, spec_approval_live(true, now, expires_at), state),
{
}

/// A decision is final: an approved or a denied request takes no second
/// decision, so a denial never turns into an approval.
proof fn lemma_a_decision_is_final(now: int, expires_at: int)
    ensures
        !spec_approval_decidable(APPROVAL_APPROVED, now, expires_at),
        !spec_approval_decidable(APPROVAL_DENIED, now, expires_at),
{
}

/// Spec: what the earlier decisions on like calls say (ADR 0056).
pub open spec fn spec_approval_precedent(
    approved: int,
    denied: int,
    all_approved: bool,
    all_denied: bool,
) -> u8 {
    if denied > 0 {
        PRECEDENT_DENIED
    } else if !all_denied {
        PRECEDENT_UNKNOWN
    } else if approved > 0 {
        PRECEDENT_APPROVED
    } else if !all_approved {
        PRECEDENT_UNKNOWN
    } else {
        PRECEDENT_NEW
    }
}

/// Returns the `PRECEDENT_*` verdict of an approval request.
pub fn approval_precedent(approved: u64, denied: u64, all_approved: bool, all_denied: bool) -> (r: u8)
    ensures
        r == spec_approval_precedent(approved as int, denied as int, all_approved, all_denied),
        r == PRECEDENT_APPROVED ==> approved > 0 && denied == 0 && all_denied,
        r == PRECEDENT_NEW ==> approved == 0 && denied == 0 && all_approved && all_denied,
{
    if denied > 0 {
        PRECEDENT_DENIED
    } else if !all_denied {
        PRECEDENT_UNKNOWN
    } else if approved > 0 {
        PRECEDENT_APPROVED
    } else if !all_approved {
        PRECEDENT_UNKNOWN
    } else {
        PRECEDENT_NEW
    }
}

/// No number of approvals hides a denial.
proof fn lemma_approvals_never_hide_a_denial(
    approved: int,
    denied: int,
    all_approved: bool,
    all_denied: bool,
)
    requires
        denied > 0,
    ensures
        spec_approval_precedent(approved, denied, all_approved, all_denied) == PRECEDENT_DENIED,
{
}

/// A part of the history never says `approved` or `new` when the full
/// history has a denial. `seen` is the part that San Mateo read, and
/// `total` is each denial. When it read all of them, the two are equal.
proof fn lemma_a_part_of_the_history_never_clears_a_call(
    approved: int,
    seen: int,
    total: int,
    all_approved: bool,
    all_denied: bool,
)
    requires
        0 <= seen <= total,
        all_denied ==> seen == total,
        total > 0,
    ensures
        ({
            let r = spec_approval_precedent(approved, seen, all_approved, all_denied);
            r == PRECEDENT_DENIED || r == PRECEDENT_UNKNOWN
        }),
{
}

/// A held call and a denied call are never an OCSF Success.
proof fn lemma_a_held_call_is_never_a_success(has_status: bool, status: int)
    ensures
        !spec_ocsf_success(GRANT_APPROVAL_PENDING == GRANT_ALLOW, has_status, status),
        !spec_ocsf_success(GRANT_APPROVAL_DENIED == GRANT_ALLOW, has_status, status),
{
}

// ------------------------------------------------------------ delete impact

/// Delete impact: the grant does not list the integration. It loses
/// nothing.
pub const LOSS_NONE: u8 = 0;
/// Delete impact: the grant lists the integration and other integrations.
/// It loses the integration and keeps the others.
pub const LOSS_NARROWED: u8 = 1;
/// Delete impact: the grant lists only the integration. After the delete,
/// the grant refuses each call.
pub const LOSS_DEAD: u8 = 2;

/// Spec: what one grant loses when an integration is deleted.
pub open spec fn spec_integration_loss(lists_key: bool, other_keys: int) -> u8 {
    if !lists_key {
        LOSS_NONE
    } else if other_keys > 0 {
        LOSS_NARROWED
    } else {
        LOSS_DEAD
    }
}

/// Returns what one grant loses when an integration is deleted (ADR 0051).
pub fn integration_loss(lists_key: bool, other_keys: u64) -> (r: u8)
    ensures
        r == spec_integration_loss(lists_key, other_keys as int),
        (r == LOSS_NONE) == !lists_key,
        r <= LOSS_DEAD,
{
    if !lists_key {
        LOSS_NONE
    } else if other_keys > 0 {
        LOSS_NARROWED
    } else {
        LOSS_DEAD
    }
}

/// A dead grant refuses each call after the delete. A call that the grant
/// still lists after the delete is for one of its other integrations, so
/// `has_after` needs `other_keys > 0`.
proof fn lemma_dead_grant_refuses_each_call(
    lists_key: bool,
    other_keys: int,
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    same_end_user: bool,
    has_after: bool,
    may_write: bool,
    needs_write: bool,
)
    requires
        spec_integration_loss(lists_key, other_keys) == LOSS_DEAD,
        other_keys >= 0,
        has_after ==> other_keys > 0,
    ensures
        !spec_grant_allows(
            revoked,
            now,
            expires_at,
            uses,
            max_uses,
            same_end_user,
            has_after,
            may_write,
            needs_write,
        ),
{
}

/// A grant that does not list the integration allows the same calls after
/// the delete. The delete removes the integration only: a call to another
/// integration keeps the answer of `has_before`.
proof fn lemma_untouched_grant_keeps_each_call(
    lists_key: bool,
    other_keys: int,
    call_is_deleted_key: bool,
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    same_end_user: bool,
    has_before: bool,
    may_write: bool,
    needs_write: bool,
)
    requires
        spec_integration_loss(lists_key, other_keys) == LOSS_NONE,
        call_is_deleted_key ==> (has_before == lists_key),
    ensures
        spec_grant_allows(
            revoked,
            now,
            expires_at,
            uses,
            max_uses,
            same_end_user,
            has_before && !call_is_deleted_key,
            may_write,
            needs_write,
        ) == spec_grant_allows(
            revoked,
            now,
            expires_at,
            uses,
            max_uses,
            same_end_user,
            has_before,
            may_write,
            needs_write,
        ),
{
}

/// Delete impact: no connection and no live grant uses the integration.
pub const IMPACT_NONE: u8 = 0;
/// Delete impact: the delete ends connections, and no live grant loses.
pub const IMPACT_ENDS: u8 = 1;
/// Delete impact: a live grant loses the integration.
pub const IMPACT_BREAKS: u8 = 2;

/// Spec: the verdict of an integration delete.
pub open spec fn spec_delete_impact(connections: int, grants: int) -> u8 {
    if grants > 0 {
        IMPACT_BREAKS
    } else if connections > 0 {
        IMPACT_ENDS
    } else {
        IMPACT_NONE
    }
}

/// Returns the verdict of an integration delete (ADR 0051). The verdict
/// is `IMPACT_NONE` only when nothing uses the integration, and
/// `IMPACT_BREAKS` when a live grant loses it.
pub fn delete_impact(connections: u64, grants: u64) -> (r: u8)
    ensures
        r == spec_delete_impact(connections as int, grants as int),
        (r == IMPACT_NONE) == (connections == 0 && grants == 0),
        (r == IMPACT_BREAKS) == (grants > 0),
        r <= IMPACT_BREAKS,
{
    if grants > 0 {
        IMPACT_BREAKS
    } else if connections > 0 {
        IMPACT_ENDS
    } else {
        IMPACT_NONE
    }
}

/// More connections or more losing grants never give a milder verdict.
proof fn lemma_delete_impact_is_monotonic(c1: int, g1: int, c2: int, g2: int)
    requires
        0 <= c1 <= c2,
        0 <= g1 <= g2,
    ensures
        spec_delete_impact(c1, g1) <= spec_delete_impact(c2, g2),
{
}

/// A call that San Mateo refused before the grant check is never an OCSF
/// Success.
proof fn lemma_an_invalid_request_is_never_a_success(has_status: bool, status: int)
    ensures
        !spec_ocsf_success(GRANT_INVALID_REQUEST == GRANT_ALLOW, has_status, status),
{
}

// ------------------------------------------------------------ token exchange

/// Spec: the lowest of three access classes, capped at `FIT_WRITE`.
pub open spec fn spec_exchange_access(parent: u8, actor: u8, asked: u8) -> u8 {
    let pa = if parent < actor { parent } else { actor };
    let r = if pa < asked { pa } else { asked };
    if r > FIT_WRITE { FIT_WRITE } else { r }
}

/// Returns the access class of one integration of an exchanged grant
/// (ADR 0048): the lowest of the parent grant, the actor and the request.
pub fn exchange_access(parent: u8, actor: u8, asked: u8) -> (r: u8)
    ensures
        r == spec_exchange_access(parent, actor, asked),
        r <= parent,
        r <= actor,
        r <= asked,
        r <= FIT_WRITE,
        r == FIT_WRITE ==> parent >= FIT_WRITE && actor >= FIT_WRITE && asked >= FIT_WRITE,
        r != FIT_DROP ==> parent != FIT_DROP && actor != FIT_DROP && asked != FIT_DROP,
{
    let pa = if parent < actor { parent } else { actor };
    let r = if pa < asked { pa } else { asked };
    if r > FIT_WRITE { FIT_WRITE } else { r }
}

/// Spec: the integrations of a model as access classes.
pub open spec fn spec_class_of(g: Map<int, bool>, k: int) -> u8 {
    if !g.dom().contains(k) {
        FIT_DROP
    } else if g[k] {
        FIT_WRITE
    } else {
        FIT_READ
    }
}

/// An exchange is a narrowing by the actor and then by the request. Each
/// call that the exchanged grant allows, the parent grant allows, and so
/// does a grant with the trust of the actor. Thus a token exchange never
/// widens either side.
proof fn lemma_exchange_never_widens(
    parent: GrantModel,
    actor: GrantModel,
    asked: GrantModel,
    c: CallModel,
    now: int,
)
    requires
        actor.end_user == parent.end_user,
        spec_model_allows(spec_narrow(spec_narrow(parent, actor), asked), c, now),
    ensures
        spec_model_allows(parent, c, now),
        spec_model_allows(actor, c, now),
{
    lemma_narrowing_never_widens(spec_narrow(parent, actor), asked, c, now);
    lemma_narrowing_never_widens(parent, actor, c, now);
}

/// The class that `exchange_access` gives one integration is the class of
/// that integration in the exchanged model.
proof fn lemma_exchange_access_is_the_model(
    p: Map<int, bool>,
    a: Map<int, bool>,
    q: Map<int, bool>,
    k: int,
)
    ensures
        spec_exchange_access(spec_class_of(p, k), spec_class_of(a, k), spec_class_of(q, k))
            == spec_class_of(spec_narrow_integrations(spec_narrow_integrations(p, a), q), k),
{
}

// ------------------------------------------------------------ agent access

/// Spec: the access class of the agents after one more grant.
pub open spec fn spec_agent_access(so_far: u8, standing: u8, may_write: bool) -> u8 {
    if standing != GRANT_ALLOW || so_far >= FIT_WRITE {
        so_far
    } else if may_write {
        FIT_WRITE
    } else {
        FIT_READ
    }
}

/// Returns the access class that the agents of a person have to one
/// integration, after one more grant that lists it (ADR 0060).
pub fn agent_access(so_far: u8, standing: u8, may_write: bool) -> (r: u8)
    ensures
        r == spec_agent_access(so_far, standing, may_write),
        r >= so_far,
        so_far <= FIT_WRITE ==> r <= FIT_WRITE,
{
    if standing != GRANT_ALLOW || so_far >= FIT_WRITE {
        so_far
    } else if may_write {
        FIT_WRITE
    } else {
        FIT_READ
    }
}

/// Spec: the class over a list of grants, each with its standing and its
/// write access.
pub open spec fn spec_agents_access(grants: Seq<(u8, bool)>) -> u8
    decreases grants.len(),
{
    if grants.len() == 0 {
        FIT_DROP
    } else {
        spec_agent_access(
            spec_agents_access(grants.drop_last()),
            grants.last().0,
            grants.last().1,
        )
    }
}

/// The class never hides a grant: it is at least the class of each grant
/// of the list that stands.
proof fn lemma_agents_access_covers_each_grant(grants: Seq<(u8, bool)>, i: int)
    requires
        0 <= i < grants.len(),
        grants[i].0 == GRANT_ALLOW,
    ensures
        spec_agents_access(grants) >= FIT_READ,
        grants[i].1 ==> spec_agents_access(grants) >= FIT_WRITE,
    decreases grants.len(),
{
    if i < grants.len() - 1 {
        assert(grants.drop_last()[i] == grants[i]);
        lemma_agents_access_covers_each_grant(grants.drop_last(), i);
    }
}

/// When the class is `FIT_DROP`, each grant of the list refuses each call.
/// When it is `FIT_READ`, each grant refuses each write.
proof fn lemma_no_agent_does_more_than_the_access_says(
    grants: Seq<(u8, bool)>,
    i: int,
    revoked: bool,
    now: int,
    expires_at: int,
    uses: int,
    max_uses: int,
    same_end_user: bool,
    has_integration: bool,
    needs_write: bool,
)
    requires
        0 <= i < grants.len(),
        grants[i].0 == spec_grant_standing(revoked, now, expires_at, uses, max_uses),
        spec_agents_access(grants) == FIT_DROP || (spec_agents_access(grants) == FIT_READ
            && needs_write),
    ensures
        !spec_grant_allows(
            revoked,
            now,
            expires_at,
            uses,
            max_uses,
            same_end_user,
            has_integration,
            grants[i].1,
            needs_write,
        ),
{
    if grants[i].0 == GRANT_ALLOW {
        lemma_agents_access_covers_each_grant(grants, i);
    }
}

// ---------------------------------------------------------- sync rehearsal

/// The rehearsal sends the call.
pub const REHEARSE_SEND: u8 = 0;
/// The rehearsal refuses the call: it can change something.
pub const REHEARSE_WRITE: u8 = 1;
/// The rehearsal refuses the call: it sent its last call.
pub const REHEARSE_LIMIT: u8 = 2;

/// Spec: the decision on one provider call of a rehearsal.
pub open spec fn spec_rehearsal_call(writes: bool, sent: int, max: int) -> u8 {
    if writes {
        REHEARSE_WRITE
    } else if sent >= max {
        REHEARSE_LIMIT
    } else {
        REHEARSE_SEND
    }
}

/// Decides one provider call of a sync rehearsal (ADR 0061).
pub fn rehearsal_call(writes: bool, sent: u32, max: u32) -> (r: u8)
    ensures
        r == spec_rehearsal_call(writes, sent as int, max as int),
        r == REHEARSE_SEND ==> !writes && sent < max,
{
    if writes {
        REHEARSE_WRITE
    } else if sent >= max {
        REHEARSE_LIMIT
    } else {
        REHEARSE_SEND
    }
}

/// Spec: the calls that go out when a sync makes `calls`, in order. The
/// value of a call tells if it can change something.
pub open spec fn spec_rehearsal_sent(calls: Seq<bool>, max: int) -> Seq<bool>
    decreases calls.len(),
{
    if calls.len() == 0 {
        Seq::empty()
    } else {
        let before = spec_rehearsal_sent(calls.drop_last(), max);
        if spec_rehearsal_call(calls.last(), before.len() as int, max) == REHEARSE_SEND {
            before.push(calls.last())
        } else {
            before
        }
    }
}

/// No call that can change something goes out, and at most `max` calls go
/// out, for each list of calls.
proof fn lemma_rehearsal_sends_only_reads(calls: Seq<bool>, max: int)
    requires
        max >= 0,
    ensures
        spec_rehearsal_sent(calls, max).len() <= max,
        forall|i: int|
            0 <= i < spec_rehearsal_sent(calls, max).len() ==> !spec_rehearsal_sent(calls, max)[i],
    decreases calls.len(),
{
    if calls.len() > 0 {
        lemma_rehearsal_sends_only_reads(calls.drop_last(), max);
    }
}

/// A sync that makes at most `max` calls, all reads, gets each of them: a
/// rehearsal of it is the same as a run.
proof fn lemma_rehearsal_sends_each_read_of_a_small_sync(calls: Seq<bool>, max: int)
    requires
        calls.len() <= max,
        forall|i: int| 0 <= i < calls.len() ==> !calls[i],
    ensures
        spec_rehearsal_sent(calls, max) =~= calls,
    decreases calls.len(),
{
    if calls.len() > 0 {
        assert(!calls[calls.len() - 1]);
        assert forall|i: int| 0 <= i < calls.drop_last().len() implies !calls.drop_last()[i] by {
            assert(calls.drop_last()[i] == calls[i]);
        }
        lemma_rehearsal_sends_each_read_of_a_small_sync(calls.drop_last(), max);
    }
}

// -------------------------------------------------------- transaction token

/// The longest life of a transaction token: 5 minutes (ADR 0045).
pub const MAX_TXN_TOKEN_TTL_MS: u64 = 300_000;

/// Spec: the expiry of a transaction token. Its life is `ttl`, at most
/// `MAX_TXN_TOKEN_TTL_MS`, cut at `u64::MAX` and at the chain expiry.
pub open spec fn spec_txn_token_expiry(now: int, ttl: int, chain: int) -> int {
    spec_min(
        spec_min(now + spec_min(ttl, MAX_TXN_TOKEN_TTL_MS as int), u64::MAX as int),
        chain,
    )
}

/// Returns the expiry of a transaction token for a grant call (ADR 0045).
pub fn txn_token_expiry_ms(now_ms: u64, ttl_ms: u64, chain_expires_at_ms: u64) -> (r: u64)
    ensures
        r as int == spec_txn_token_expiry(now_ms as int, ttl_ms as int, chain_expires_at_ms as int),
{
    let ttl = if ttl_ms > MAX_TXN_TOKEN_TTL_MS {
        MAX_TXN_TOKEN_TTL_MS
    } else {
        ttl_ms
    };
    let wanted = if now_ms > u64::MAX - ttl {
        u64::MAX
    } else {
        now_ms + ttl
    };
    if wanted < chain_expires_at_ms {
        wanted
    } else {
        chain_expires_at_ms
    }
}

/// A transaction token never outlives its grant chain. Thus a downstream
/// never holds a live token of a grant that has expired.
proof fn lemma_txn_token_never_outlives_the_chain(now: u64, ttl: u64, chain: u64)
    ensures
        spec_txn_token_expiry(now as int, ttl as int, chain as int) <= chain as int,
{
}

/// A transaction token never lives longer than `MAX_TXN_TOKEN_TTL_MS`,
/// whatever life the configuration asks for.
proof fn lemma_txn_token_is_short(now: u64, ttl: u64, chain: u64)
    ensures
        spec_txn_token_expiry(now as int, ttl as int, chain as int) <= now as int
            + MAX_TXN_TOKEN_TTL_MS as int,
{
}

/// A transaction token of a live chain with a life that is not zero
/// expires after `now`, in milliseconds. `txn_token_live` checks the whole
/// seconds of the `exp` claim.
proof fn lemma_txn_token_live_while_the_chain_is_live(now: u64, ttl: u64, chain: u64)
    requires
        now < chain,
        0 < ttl,
    ensures
        spec_txn_token_expiry(now as int, ttl as int, chain as int) > now as int,
{
}

/// Spec: a token is live before its `exp` claim, the whole second at or
/// before its expiry (RFC 7519, 4.1.4).
pub open spec fn spec_txn_token_live(now: int, expires_at: int) -> bool {
    now < expires_at / 1000 * 1000
}

/// Tells whether a transaction token is live at `now_ms`, as the upstream
/// reads it. The proxy asks this before each send (ADR 0045).
pub fn txn_token_live(now_ms: u64, expires_at_ms: u64) -> (r: bool)
    ensures
        r == spec_txn_token_live(now_ms as int, expires_at_ms as int),
{
    now_ms / 1000 < expires_at_ms / 1000
}

/// A new token with a life of 1 second or more is live exactly while `now`
/// is before the last whole second of the chain. Thus a new token fails the
/// check only when no token of the chain can pass it.
proof fn lemma_new_txn_token_is_live_to_the_last_second(now: u64, ttl: u64, chain: u64)
    requires
        1000 <= ttl,
        now as int + MAX_TXN_TOKEN_TTL_MS as int <= u64::MAX as int,
    ensures
        spec_txn_token_live(
            now as int,
            spec_txn_token_expiry(now as int, ttl as int, chain as int),
        ) <==> (now as int) < (chain as int) / 1000 * 1000,
{
}

/// A token that is live by its `exp` claim has a live chain. Thus the
/// proxy never sends a token of a grant that has expired.
proof fn lemma_live_txn_token_has_a_live_chain(at: u64, now: u64, ttl: u64, chain: u64)
    requires
        spec_txn_token_live(
            at as int,
            spec_txn_token_expiry(now as int, ttl as int, chain as int),
        ),
    ensures
        at < chain,
{
}

// ---------------------------------------------------------- security events

/// The verdict of a security event check: the SET is good.
pub const SET_ACCEPT: u8 = 0;
/// The issuer is not trusted, or the type, the key or the signature is
/// wrong.
pub const SET_UNTRUSTED: u8 = 1;
/// The audience is not this receiver.
pub const SET_WRONG_AUDIENCE: u8 = 2;
/// The SET breaks the SET rules of SSF.
pub const SET_MALFORMED: u8 = 3;
/// The SET is issued after `now`, by more than the clock skew.
pub const SET_NOT_YET_VALID: u8 = 4;
/// The SET is as old as the age limit, or older.
pub const SET_TOO_OLD: u8 = 5;

/// Spec: a SET (RFC 8417) is accepted when it is trusted, for this
/// receiver and well formed, is issued at most `skew` after `now`, and is
/// younger than `max_age` (ADR 0044).
pub open spec fn spec_set_accepts(
    trusted: bool,
    audience_ok: bool,
    well_formed: bool,
    now: int,
    iat: int,
    max_age: int,
    skew: int,
) -> bool {
    &&& trusted
    &&& audience_ok
    &&& well_formed
    &&& iat <= now + skew
    &&& now < iat + max_age
}

/// Checks one Security Event Token and returns a `SET_*` verdict.
pub fn set_check(
    trusted: bool,
    audience_ok: bool,
    well_formed: bool,
    now_ms: u64,
    iat_ms: u64,
    max_age_ms: u64,
    skew_ms: u64,
) -> (r: u8)
    ensures
        (r == SET_ACCEPT) == spec_set_accepts(
            trusted,
            audience_ok,
            well_formed,
            now_ms as int,
            iat_ms as int,
            max_age_ms as int,
            skew_ms as int,
        ),
        r <= SET_TOO_OLD,
        !trusted ==> r == SET_UNTRUSTED,
{
    if !trusted {
        SET_UNTRUSTED
    } else if !audience_ok {
        SET_WRONG_AUDIENCE
    } else if !well_formed {
        SET_MALFORMED
    } else if iat_ms > now_ms && iat_ms - now_ms > skew_ms {
        SET_NOT_YET_VALID
    } else if now_ms >= iat_ms && now_ms - iat_ms >= max_age_ms {
        SET_TOO_OLD
    } else {
        SET_ACCEPT
    }
}

/// Deny by default: a SET of an untrusted issuer, for another audience or
/// against the SSF rules is never accepted, whatever its times.
proof fn lemma_set_denies_by_default(
    trusted: bool,
    audience_ok: bool,
    well_formed: bool,
    now: int,
    iat: int,
    max_age: int,
    skew: int,
)
    requires
        !trusted || !audience_ok || !well_formed,
    ensures
        !spec_set_accepts(trusted, audience_ok, well_formed, now, iat, max_age, skew),
{
}

/// Age is final: once a SET is too old, no later time accepts it. So the
/// store can drop a used `jti` at `iat + max_age`: a replay after that
/// time fails the age check.
proof fn lemma_set_age_is_final(t1: int, t2: int, iat: int, max_age: int, skew: int)
    requires
        t1 >= iat + max_age,
        t2 >= t1,
    ensures
        !spec_set_accepts(true, true, true, t1, iat, max_age, skew),
        !spec_set_accepts(true, true, true, t2, iat, max_age, skew),
{
}

/// An accepted SET is in its replay window: `now` is before `iat +
/// max_age`, where the store keeps its `jti`, and its `iat` is at most
/// `skew` after `now`.
proof fn lemma_set_accept_is_in_the_window(
    now: int,
    iat: int,
    max_age: int,
    skew: int,
)
    requires
        spec_set_accepts(true, true, true, now, iat, max_age, skew),
    ensures
        now < iat + max_age,
        iat - skew <= now,
{
}

// ------------------------------------------------------------------- DPoP

/// The verdict of a DPoP proof check: the proof is good.
pub const DPOP_ACCEPT: u8 = 0;
/// The type, the algorithm, the key or the signature of the proof is wrong.
pub const DPOP_NOT_SIGNED: u8 = 1;
/// The proof names another method or another URL.
pub const DPOP_WRONG_REQUEST: u8 = 2;
/// The proof names another token.
pub const DPOP_WRONG_TOKEN: u8 = 3;
/// The proof is issued after `now`, by more than the clock skew.
pub const DPOP_NOT_YET_VALID: u8 = 4;
/// The proof is older than the limit.
pub const DPOP_TOO_OLD: u8 = 5;

/// Spec: a DPoP proof is accepted.
pub open spec fn spec_dpop_accepts(
    signed: bool,
    request_ok: bool,
    token_ok: bool,
    now: int,
    iat: int,
    max_age: int,
    skew: int,
) -> bool {
    &&& signed
    &&& request_ok
    &&& token_ok
    &&& iat <= now + skew
    &&& !(now >= iat && now - iat >= max_age)
}

/// Checks one DPoP proof (RFC 9449) and returns a `DPOP_*` verdict.
pub fn dpop_proof_check(
    signed: bool,
    request_ok: bool,
    token_ok: bool,
    now_ms: u64,
    iat_ms: u64,
    max_age_ms: u64,
    skew_ms: u64,
) -> (r: u8)
    ensures
        (r == DPOP_ACCEPT) == spec_dpop_accepts(
            signed,
            request_ok,
            token_ok,
            now_ms as int,
            iat_ms as int,
            max_age_ms as int,
            skew_ms as int,
        ),
        r <= DPOP_TOO_OLD,
        !signed ==> r == DPOP_NOT_SIGNED,
        r == DPOP_ACCEPT ==> (now_ms as int) < (iat_ms as int) + (max_age_ms as int),
{
    if !signed {
        DPOP_NOT_SIGNED
    } else if !request_ok {
        DPOP_WRONG_REQUEST
    } else if !token_ok {
        DPOP_WRONG_TOKEN
    } else if iat_ms > now_ms && iat_ms - now_ms > skew_ms {
        DPOP_NOT_YET_VALID
    } else if now_ms >= iat_ms && now_ms - iat_ms >= max_age_ms {
        DPOP_TOO_OLD
    } else {
        DPOP_ACCEPT
    }
}

/// Deny by default: a proof with a bad signature, for another request or
/// for another token is never accepted, whatever its times.
proof fn lemma_dpop_denies_by_default(
    signed: bool,
    request_ok: bool,
    token_ok: bool,
    now: int,
    iat: int,
    max_age: int,
    skew: int,
)
    requires
        !signed || !request_ok || !token_ok,
    ensures
        !spec_dpop_accepts(signed, request_ok, token_ok, now, iat, max_age, skew),
{
}

/// Age is final: once a proof is too old, no later time accepts it. So the
/// store can drop a used `jti` at `iat + max_age`: a replay after that time
/// fails the age check.
proof fn lemma_dpop_age_is_final(t1: int, t2: int, iat: int, max_age: int, skew: int)
    requires
        t1 <= t2,
        t1 >= iat,
        t1 - iat >= max_age,
    ensures
        !spec_dpop_accepts(true, true, true, t2, iat, max_age, skew),
{
}

/// An accepted proof is younger than the time that the store keeps its
/// `jti`.
proof fn lemma_dpop_accept_is_inside_the_kept_time(
    now: int,
    iat: int,
    max_age: int,
    skew: int,
)
    requires
        max_age >= 0,
        spec_dpop_accepts(true, true, true, now, iat, max_age, skew),
    ensures
        now < iat + max_age,
{
}

/// The verdict of a sender check: the holder may use the grant.
pub const SENDER_ALLOW: u8 = 0;
/// The grant requires DPoP, and the request has no DPoP proof.
pub const SENDER_NEEDS_DPOP: u8 = 1;
/// The DPoP proof is not good.
pub const SENDER_BAD_PROOF: u8 = 2;
/// The DPoP proof is signed with another key than the key of the grant.
pub const SENDER_WRONG_KEY: u8 = 3;
/// The holder may use the grant, and the grant is bound to the key of the
/// proof now.
pub const SENDER_BIND: u8 = 4;
/// The request uses the DPoP scheme, and the grant does not require DPoP.
pub const SENDER_NOT_BOUND: u8 = 5;

/// Spec: the sender may use the grant, with no new binding.
pub open spec fn spec_sender_allows(
    required: bool,
    bound: bool,
    dpop_scheme: bool,
    proof_ok: bool,
    key_match: bool,
) -> bool {
    if required {
        dpop_scheme && proof_ok && bound && key_match
    } else {
        !dpop_scheme
    }
}

/// Spec: the sender may use the grant, and binds it to the key of the
/// proof.
pub open spec fn spec_sender_binds(
    required: bool,
    bound: bool,
    dpop_scheme: bool,
    proof_ok: bool,
) -> bool {
    required && dpop_scheme && proof_ok && !bound
}

/// Checks the sender of one grant request and returns a `SENDER_*`
/// verdict (ADR 0046).
pub fn sender_check(
    required: bool,
    bound: bool,
    dpop_scheme: bool,
    proof_ok: bool,
    key_match: bool,
) -> (r: u8)
    ensures
        (r == SENDER_ALLOW) == spec_sender_allows(
            required,
            bound,
            dpop_scheme,
            proof_ok,
            key_match,
        ),
        (r == SENDER_BIND) == spec_sender_binds(required, bound, dpop_scheme, proof_ok),
        r <= SENDER_NOT_BOUND,
        required && !dpop_scheme ==> r == SENDER_NEEDS_DPOP,
{
    if !required {
        if dpop_scheme {
            SENDER_NOT_BOUND
        } else {
            SENDER_ALLOW
        }
    } else if !dpop_scheme {
        SENDER_NEEDS_DPOP
    } else if !proof_ok {
        SENDER_BAD_PROOF
    } else if !bound {
        SENDER_BIND
    } else if !key_match {
        SENDER_WRONG_KEY
    } else {
        SENDER_ALLOW
    }
}

/// A grant that requires DPoP never takes a bearer request: a stolen token
/// alone does not use it.
proof fn lemma_dpop_grant_refuses_a_bearer_token(bound: bool, proof_ok: bool, key_match: bool)
    ensures
        !spec_sender_allows(true, bound, false, proof_ok, key_match),
        !spec_sender_binds(true, bound, false, proof_ok),
{
}

/// A bound grant never takes a proof of another key, and never binds
/// again.
proof fn lemma_bound_grant_keeps_its_key(dpop_scheme: bool, proof_ok: bool)
    ensures
        !spec_sender_allows(true, true, dpop_scheme, proof_ok, false),
        !spec_sender_binds(true, true, dpop_scheme, proof_ok),
{
}

/// Returns the `require_dpop` flag of a narrowed grant.
pub fn grant_narrow_dpop(parent: bool, asked: bool) -> (r: bool)
    ensures
        parent ==> r,
        asked ==> r,
        r ==> parent || asked,
{
    parent || asked
}

/// A narrowed grant keeps the rule: whatever the child asks, a child of a
/// grant that requires DPoP takes no bearer request.
proof fn lemma_narrowed_grant_keeps_dpop(
    asked: bool,
    bound: bool,
    proof_ok: bool,
    key_match: bool,
)
    ensures
        !spec_sender_allows(grant_narrow_dpop_spec(true, asked), bound, false, proof_ok, key_match),
{
}

/// Spec of [`grant_narrow_dpop`], for the lemma.
pub open spec fn grant_narrow_dpop_spec(parent: bool, asked: bool) -> bool {
    parent || asked
}

// --------------------------------------------------------- encryption keys

/// The state of an encryption key: it seals each new value.
pub const KEY_ACTIVE: u8 = 0;
/// The key is in the ring, is not active, and stored values need it.
pub const KEY_IN_USE: u8 = 1;
/// No stored value needs the key, but the lookup hashes do.
pub const KEY_LOOKUP: u8 = 2;
/// Nothing needs the key: the ring can drop it.
pub const KEY_UNUSED: u8 = 3;
/// Stored values name the key, and the ring does not hold it: they do not
/// open.
pub const KEY_MISSING: u8 = 4;

/// Returns the `KEY_*` state of one encryption key (ADR 0052).
pub fn key_state(in_ring: bool, active: bool, lookup: bool, sealed: u64) -> (r: u8)
    ensures
        r == spec_key_state(in_ring, active, lookup, sealed as int),
{
    if !in_ring {
        KEY_MISSING
    } else if active {
        KEY_ACTIVE
    } else if sealed > 0 {
        KEY_IN_USE
    } else if lookup {
        KEY_LOOKUP
    } else {
        KEY_UNUSED
    }
}

/// Spec of [`key_state`].
pub open spec fn spec_key_state(in_ring: bool, active: bool, lookup: bool, sealed: int) -> u8 {
    if !in_ring {
        KEY_MISSING
    } else if active {
        KEY_ACTIVE
    } else if sealed > 0 {
        KEY_IN_USE
    } else if lookup {
        KEY_LOOKUP
    } else {
        KEY_UNUSED
    }
}

/// Model: the key id of each stored value, and how many name `k`.
pub open spec fn spec_sealed_with(values: Seq<int>, k: int) -> int
    decreases values.len(),
{
    if values.len() == 0 {
        0
    } else {
        spec_sealed_with(values.drop_last(), k) + if values.last() == k {
            1int
        } else {
            0int
        }
    }
}

/// Model: the ring holds the key of each stored value.
pub open spec fn spec_ring_opens(ring: Set<int>, values: Seq<int>) -> bool {
    forall|i: int| 0 <= i < values.len() ==> ring.contains(#[trigger] values[i])
}

/// A count of zero means that no value names the key.
proof fn lemma_zero_count_names_no_value(values: Seq<int>, k: int)
    ensures
        spec_sealed_with(values, k) >= 0,
        spec_sealed_with(values, k) == 0 ==> forall|i: int|
            0 <= i < values.len() ==> #[trigger] values[i] != k,
    decreases values.len(),
{
    if values.len() > 0 {
        let d = values.drop_last();
        lemma_zero_count_names_no_value(d, k);
        if spec_sealed_with(values, k) == 0 {
            assert forall|i: int| 0 <= i < values.len() implies #[trigger] values[i] != k by {
                if i < values.len() - 1 {
                    assert(values[i] == d[i]);
                }
            }
        }
    }
}

/// To drop an unused key loses nothing: the ring without it still opens
/// each value, still seals and still makes the lookup hashes.
proof fn lemma_drop_of_an_unused_key_loses_nothing(
    ring: Set<int>,
    active: int,
    lookup: int,
    values: Seq<int>,
    k: int,
)
    requires
        ring.contains(active),
        ring.contains(lookup),
        spec_ring_opens(ring, values),
        spec_key_state(ring.contains(k), k == active, k == lookup, spec_sealed_with(values, k))
            == KEY_UNUSED,
    ensures
        spec_ring_opens(ring.remove(k), values),
        ring.remove(k).contains(active),
        ring.remove(k).contains(lookup),
{
    lemma_zero_count_names_no_value(values, k);
}

/// A re-seal of one value with the active key keeps each value readable.
proof fn lemma_reseal_keeps_each_value_open(
    ring: Set<int>,
    active: int,
    values: Seq<int>,
    i: int,
)
    requires
        ring.contains(active),
        spec_ring_opens(ring, values),
        0 <= i < values.len(),
    ensures
        spec_ring_opens(ring, values.update(i, active)),
{
    let after = values.update(i, active);
    assert forall|j: int| 0 <= j < after.len() implies ring.contains(#[trigger] after[j]) by {
        if j != i {
            assert(after[j] == values[j]);
        }
    }
}

/// When each value names the active key, no other key is in use.
proof fn lemma_a_full_reseal_frees_each_old_key(values: Seq<int>, active: int, k: int)
    requires
        k != active,
        forall|i: int| 0 <= i < values.len() ==> #[trigger] values[i] == active,
    ensures
        spec_sealed_with(values, k) == 0,
    decreases values.len(),
{
    if values.len() > 0 {
        let d = values.drop_last();
        assert forall|i: int| 0 <= i < d.len() implies #[trigger] d[i] == active by {
            assert(d[i] == values[i]);
        }
        lemma_a_full_reseal_frees_each_old_key(d, active, k);
        assert(values.last() == values[values.len() - 1]);
    }
}

// ------------------------------------------------------------ catalog diff

/// Catalog diff: the new catalog changes nothing for the provider.
pub const CATALOG_SAME: u8 = 0;
/// Catalog diff: a field changes, but no host and no auth mode.
pub const CATALOG_CHANGED: u8 = 1;
/// Catalog diff: the auth mode changes. The connections stop.
pub const CATALOG_BREAKS: u8 = 2;
/// Catalog diff: a new host gets a secret, the tokens or the end user.
pub const CATALOG_EGRESS: u8 = 3;
/// Catalog diff: the new catalog has no such provider.
pub const CATALOG_GONE: u8 = 4;

/// The verdict of a new catalog for one provider in use (ADR 0054).
pub open spec fn spec_catalog_change(gone: bool, egress: bool, mode: bool, changed: bool) -> u8 {
    if gone {
        CATALOG_GONE
    } else if egress {
        CATALOG_EGRESS
    } else if mode {
        CATALOG_BREAKS
    } else if changed {
        CATALOG_CHANGED
    } else {
        CATALOG_SAME
    }
}

/// The verdicts that stop a new catalog until a person reads it.
pub open spec fn spec_catalog_blocks(verdict: u8) -> bool {
    verdict >= CATALOG_BREAKS
}

pub fn catalog_change(gone: bool, egress: bool, mode: bool, changed: bool) -> (r: u8)
    ensures
        r == spec_catalog_change(gone, egress, mode, changed),
        r <= CATALOG_GONE,
{
    if gone {
        CATALOG_GONE
    } else if egress {
        CATALOG_EGRESS
    } else if mode {
        CATALOG_BREAKS
    } else if changed {
        CATALOG_CHANGED
    } else {
        CATALOG_SAME
    }
}

pub fn catalog_blocks(verdict: u8) -> (r: bool)
    ensures
        r == spec_catalog_blocks(verdict),
{
    verdict >= CATALOG_BREAKS
}

/// A new host that gets a secret, the tokens or the end user is never
/// rated below egress: only a missing provider is rated above it.
proof fn lemma_catalog_new_host_is_never_hidden(gone: bool, mode: bool, changed: bool)
    ensures
        spec_catalog_change(gone, true, mode, changed) >= CATALOG_EGRESS,
        !gone ==> spec_catalog_change(gone, true, mode, changed) == CATALOG_EGRESS,
{
}

/// The verdict is "same" only when no fact is true.
proof fn lemma_catalog_same_only_when_nothing_changes(
    gone: bool,
    egress: bool,
    mode: bool,
    changed: bool,
)
    ensures
        (spec_catalog_change(gone, egress, mode, changed) == CATALOG_SAME) == (!gone && !egress
            && !mode && !changed),
{
}

/// The gate blocks a new catalog exactly when a provider in use is gone,
/// sends a secret, the tokens or the end user to a new host, or changes its
/// auth mode. A change of another field never blocks.
proof fn lemma_catalog_blocks_exactly_the_dangerous_facts(
    gone: bool,
    egress: bool,
    mode: bool,
    changed: bool,
)
    ensures
        spec_catalog_blocks(spec_catalog_change(gone, egress, mode, changed)) == (gone || egress
            || mode),
{
}

/// OAuth client choice: no way to get a client. The developer must act.
pub const OAUTH_CLIENT_NONE: u8 = 0;
/// OAuth client choice: the client of the integration.
pub const OAUTH_CLIENT_REGISTERED: u8 = 1;
/// OAuth client choice: refused. The client of the integration belongs to
/// another authorization server.
pub const OAUTH_CLIENT_WRONG_ISSUER: u8 = 2;
/// OAuth client choice: the published client document.
pub const OAUTH_CLIENT_DOCUMENT: u8 = 3;
/// OAuth client choice: dynamic client registration.
pub const OAUTH_CLIENT_DYNAMIC: u8 = 4;

/// The `iss` rule of RFC 9207: a value must be the issuer of the flow, and
/// a server that says it sends one must send one.
pub open spec fn spec_iss_accepted(supported: bool, present: bool, equal: bool) -> bool {
    (present ==> equal) && (supported ==> present)
}

pub fn iss_accepted(supported: bool, present: bool, equal: bool) -> (r: bool)
    ensures
        r == spec_iss_accepted(supported, present, equal),
{
    if present {
        equal
    } else {
        !supported
    }
}

/// The client choice of a flow with a discovered authorization server.
pub open spec fn spec_oauth_client_choice(
    registered: bool,
    issuer_match: bool,
    document: bool,
    dynamic_on: bool,
    dynamic_offered: bool,
) -> u8 {
    if registered {
        if issuer_match {
            OAUTH_CLIENT_REGISTERED
        } else {
            OAUTH_CLIENT_WRONG_ISSUER
        }
    } else if document {
        OAUTH_CLIENT_DOCUMENT
    } else if dynamic_on && dynamic_offered {
        OAUTH_CLIENT_DYNAMIC
    } else {
        OAUTH_CLIENT_NONE
    }
}

pub fn oauth_client_choice(
    registered: bool,
    issuer_match: bool,
    document: bool,
    dynamic_on: bool,
    dynamic_offered: bool,
) -> (r: u8)
    ensures
        r == spec_oauth_client_choice(
            registered,
            issuer_match,
            document,
            dynamic_on,
            dynamic_offered,
        ),
        r <= OAUTH_CLIENT_DYNAMIC,
{
    if registered {
        if issuer_match {
            OAUTH_CLIENT_REGISTERED
        } else {
            OAUTH_CLIENT_WRONG_ISSUER
        }
    } else if document {
        OAUTH_CLIENT_DOCUMENT
    } else if dynamic_on && dynamic_offered {
        OAUTH_CLIENT_DYNAMIC
    } else {
        OAUTH_CLIENT_NONE
    }
}

/// A callback that names another issuer never ends a flow, whatever the
/// server says about `iss`.
proof fn lemma_wrong_iss_is_refused(supported: bool)
    ensures
        !spec_iss_accepted(supported, true, false),
{
}

/// A server that promises `iss` cannot lose it: an attacker who removes it
/// from the callback gains nothing.
proof fn lemma_missing_iss_is_refused_when_promised(equal: bool)
    ensures
        !spec_iss_accepted(true, false, equal),
{
}

/// San Mateo never registers a client dynamically with the setting off.
proof fn lemma_no_dynamic_client_when_off(
    registered: bool,
    issuer_match: bool,
    document: bool,
    dynamic_offered: bool,
)
    ensures
        spec_oauth_client_choice(registered, issuer_match, document, false, dynamic_offered)
            != OAUTH_CLIENT_DYNAMIC,
{
}

/// The client of the integration goes only to its own authorization server,
/// and a wrong server never falls back to another client.
proof fn lemma_registered_client_stays_with_its_issuer(
    document: bool,
    dynamic_on: bool,
    dynamic_offered: bool,
)
    ensures
        spec_oauth_client_choice(true, false, document, dynamic_on, dynamic_offered)
            == OAUTH_CLIENT_WRONG_ISSUER,
        spec_oauth_client_choice(true, true, document, dynamic_on, dynamic_offered)
            == OAUTH_CLIENT_REGISTERED,
{
}

/// AT Protocol session: accepted.
pub const ATPROTO_ACCEPT: u8 = 0;
/// AT Protocol session: refused. The token is not bound to a key.
pub const ATPROTO_NOT_DPOP: u8 = 1;
/// AT Protocol session: refused. The token has no `atproto` scope, so its
/// account id has no meaning.
pub const ATPROTO_NO_SCOPE: u8 = 2;
/// AT Protocol session: refused. The token is for another account than the
/// one that the flow or the connection is for.
pub const ATPROTO_WRONG_ACCOUNT: u8 = 3;
/// AT Protocol session: refused. The server that gave the token is not the
/// server of the account.
pub const ATPROTO_WRONG_SERVER: u8 = 4;

/// The verdict on a token reply of an AT Protocol server.
pub open spec fn spec_atproto_session_check(
    dpop: bool,
    scope: bool,
    expected: bool,
    same_account: bool,
    own_server: bool,
) -> u8 {
    if !dpop {
        ATPROTO_NOT_DPOP
    } else if !scope {
        ATPROTO_NO_SCOPE
    } else if expected && !same_account {
        ATPROTO_WRONG_ACCOUNT
    } else if !own_server {
        ATPROTO_WRONG_SERVER
    } else {
        ATPROTO_ACCEPT
    }
}

pub fn atproto_session_check(
    dpop: bool,
    scope: bool,
    expected: bool,
    same_account: bool,
    own_server: bool,
) -> (r: u8)
    ensures
        r == spec_atproto_session_check(dpop, scope, expected, same_account, own_server),
        r <= ATPROTO_WRONG_SERVER,
{
    if !dpop {
        ATPROTO_NOT_DPOP
    } else if !scope {
        ATPROTO_NO_SCOPE
    } else if expected && !same_account {
        ATPROTO_WRONG_ACCOUNT
    } else if !own_server {
        ATPROTO_WRONG_SERVER
    } else {
        ATPROTO_ACCEPT
    }
}

/// An accepted token is bound to the key, has the `atproto` scope, comes from
/// the server of its account, and is for the expected account when there is
/// one. No other token is accepted, and each such token is.
proof fn lemma_atproto_accepts_exactly_the_account_of_the_server(
    dpop: bool,
    scope: bool,
    expected: bool,
    same_account: bool,
    own_server: bool,
)
    ensures
        spec_atproto_session_check(dpop, scope, expected, same_account, own_server)
            == ATPROTO_ACCEPT <==> dpop && scope && own_server && (expected ==> same_account),
{
}

/// A server that signs in the account of another server never makes a
/// connection, also when the flow started at that server and expects no
/// account.
proof fn lemma_atproto_foreign_server_is_refused(
    dpop: bool,
    scope: bool,
    expected: bool,
    same_account: bool,
)
    ensures
        spec_atproto_session_check(dpop, scope, expected, same_account, false) != ATPROTO_ACCEPT,
{
}

/// A connection never changes its account: a refresh expects the stored one.
proof fn lemma_atproto_account_is_stable(dpop: bool, scope: bool, own_server: bool)
    ensures
        spec_atproto_session_check(dpop, scope, true, false, own_server) != ATPROTO_ACCEPT,
{
}

// ------------------------------------------------------- integration health

/// Reply class: the provider answered the call. A 4xx that is not 401 or
/// 429 is an answer too: it tells about the request, not about the access.
pub const REPLY_ANSWERED: u8 = 0;
/// Reply class: the provider refused the credentials (401).
pub const REPLY_UNAUTHORIZED: u8 = 1;
/// Reply class: the provider asked for fewer calls (429).
pub const REPLY_RATE_LIMITED: u8 = 2;
/// Reply class: the provider failed (5xx).
pub const REPLY_SERVER_ERROR: u8 = 3;

/// Spec: the class of a reply.
pub open spec fn spec_reply_class(status: u16) -> u8 {
    if status == 401 {
        REPLY_UNAUTHORIZED
    } else if status == 429 {
        REPLY_RATE_LIMITED
    } else if status >= 500 {
        REPLY_SERVER_ERROR
    } else {
        REPLY_ANSWERED
    }
}

/// Returns the `REPLY_*` class of the HTTP status of a provider reply (ADR
/// 0070).
pub fn reply_class(status: u16) -> (r: u8)
    ensures
        r == spec_reply_class(status),
{
    if status == 401 {
        REPLY_UNAUTHORIZED
    } else if status == 429 {
        REPLY_RATE_LIMITED
    } else if status >= 500 {
        REPLY_SERVER_ERROR
    } else {
        REPLY_ANSWERED
    }
}

/// Fault scope: no connection has the fault.
pub const FAULT_NONE: u8 = 0;
/// Fault scope: one connection made calls, and it has the fault. There is no
/// other connection to compare it with.
pub const FAULT_UNSURE: u8 = 1;
/// Fault scope: some connections have the fault, and at least as many do not.
pub const FAULT_SOME: u8 = 2;
/// Fault scope: most connections have the fault.
pub const FAULT_MOST: u8 = 3;

/// Spec: the scope of a fault, over integers with no overflow.
pub open spec fn spec_fault_scope(seen: u64, hit: u64) -> u8 {
    if hit == 0 {
        FAULT_NONE
    } else if seen < 2 {
        FAULT_UNSURE
    } else if 2 * hit > seen {
        FAULT_MOST
    } else {
        FAULT_SOME
    }
}

/// Returns the `FAULT_*` scope of a fault of an integration (ADR 0070):
/// `hit` of the `seen` connections have it.
///
/// The Verus spec proves that one connection never makes `FAULT_MOST`, that
/// one more connection with the fault never lowers the scope, and that two
/// faults of one integration are never both `FAULT_MOST`.
pub fn fault_scope(seen: u64, hit: u64) -> (r: u8)
    ensures
        r == spec_fault_scope(seen, hit),
{
    if hit == 0 {
        FAULT_NONE
    } else if seen < 2 {
        FAULT_UNSURE
    } else if hit >= seen || hit > seen - hit {
        FAULT_MOST
    } else {
        FAULT_SOME
    }
}

/// A wide fault needs two or more connections with it, and more with it than
/// without it. So one person who revoked the access never looks like an
/// outage.
proof fn lemma_one_connection_is_never_a_wide_fault(seen: u64, hit: u64)
    requires
        hit <= seen,
        spec_fault_scope(seen, hit) == FAULT_MOST,
    ensures
        hit >= 2,
        hit > seen - hit,
{
}

/// The scope `FAULT_SOME` always has a witness: a connection of the same
/// integration without the fault.
proof fn lemma_some_has_a_connection_without_the_fault(seen: u64, hit: u64)
    requires
        hit <= seen,
        spec_fault_scope(seen, hit) == FAULT_SOME,
    ensures
        seen - hit >= 1,
        seen - hit >= hit,
{
}

/// One more connection with the fault never lowers the scope.
proof fn lemma_fault_scope_is_monotone(seen: u64, a: u64, b: u64)
    requires
        a <= b,
    ensures
        spec_fault_scope(seen, a) <= spec_fault_scope(seen, b),
{
}

/// Each connection counts for at most one fault. So two faults of one
/// integration are never both wide, and the report names at most one cause
/// for most connections.
proof fn lemma_at_most_one_wide_fault(seen: u64, a: u64, b: u64)
    requires
        a + b <= seen,
    ensures
        !(spec_fault_scope(seen, a) == FAULT_MOST && spec_fault_scope(seen, b) == FAULT_MOST),
{
}

} // verus!
