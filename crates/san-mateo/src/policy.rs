//! Pure policy functions: token expiry, refresh gate, failure count, retry
//! decision, backoff, refresh lease, read time and the SSRF IP classes.
//!
//! `verus/policy.rs` holds the spec and the proofs. Keep the bodies the same.
//! The test `verus_bodies_match` compares them.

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
/// Milliseconds in one day.
pub const MS_PER_DAY: u64 = 86_400_000;

/// Returns `true` when the token must be refreshed now.
///
/// A token is expired when it expires before `now + buffer`.
#[must_use]
pub const fn token_expired(now_ms: u64, expires_at_ms: u64, buffer_ms: u64) -> bool {
    if expires_at_ms <= now_ms {
        true
    } else {
        expires_at_ms - now_ms < buffer_ms
    }
}

/// Converts seconds to ms. It saturates and does not overflow.
#[must_use]
pub const fn secs_to_ms(secs: u64) -> u64 {
    if secs <= u64::MAX / 1000 {
        secs * 1000
    } else {
        u64::MAX
    }
}

/// Returns the expiry instant for `expires_in` (seconds, or ms if `in_ms`).
#[must_use]
pub const fn expires_at_ms(now_ms: u64, expires_in: u64, in_ms: bool) -> u64 {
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
#[must_use]
// The body is the same text as in the Verus spec.
#[allow(clippy::implicit_saturating_sub)]
pub const fn wait_until_ms(now_ms: u64, at_ms: u64) -> u64 {
    if at_ms > now_ms { at_ms - now_ms } else { 0 }
}

/// Returns `true` while a session is live. It ends at `expires_at_ms`.
#[must_use]
pub const fn session_live(now_ms: u64, expires_at_ms: u64) -> bool {
    now_ms < expires_at_ms
}

/// What the refresh code does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Do the refresh.
    Proceed,
    /// A refresh failed a short time ago. Wait.
    Cooldown,
    /// The refresh failed on too many days. Stop.
    Exhausted,
}

/// Decides if a refresh can start. `force` skips the checks.
#[must_use]
pub const fn refresh_gate(
    force: bool,
    exhausted: bool,
    last_failure_ms: Option<u64>,
    now_ms: u64,
    cooldown_ms: u64,
) -> Gate {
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

/// Counts a refresh failure. The count goes up at most one time each day.
/// Returns the new count and `true` when the connection is exhausted.
#[must_use]
pub const fn record_failure(
    attempts: u32,
    last_failure_day: Option<u64>,
    today: u64,
    max_days: u32,
) -> (u32, bool) {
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

/// Returns the sync frequency, raised to the minimum.
#[must_use]
pub const fn sync_frequency_ms(requested_ms: u64) -> u64 {
    if requested_ms < MIN_SYNC_FREQUENCY_MS {
        MIN_SYNC_FREQUENCY_MS
    } else {
        requested_ms
    }
}

/// Returns the wait in ms before retry number `attempt` (1-based).
///
/// The wait is `initial_ms * 2^(attempt - 1)`, capped at `cap_ms`.
#[must_use]
pub const fn backoff_ms(initial_ms: u64, attempt: u32, cap_ms: u64) -> u64 {
    let mut b: u64 = if initial_ms <= cap_ms {
        initial_ms
    } else {
        cap_ms
    };
    let mut i: u32 = 1;
    while i < attempt {
        // At the cap or at zero, the value stays. A large `attempt` costs no time.
        if b == cap_ms || b == 0 {
            return b;
        }
        // Compare with no overflow: `cap - b <= b` is `2b >= cap`.
        b = if cap_ms - b <= b { cap_ms } else { b * 2 };
        i += 1;
    }
    b
}

/// Returns `true` when an owner can take a lease now.
///
/// `held`: a lease row exists. `holder_is_owner`: the row has this owner. A
/// lease is free when no one holds it, when this owner holds it, or when it
/// ended at or before `now_ms`. The SQL of `PgStore` and `SqliteStore` uses
/// the same rule.
#[must_use]
pub const fn lease_free(held: bool, holder_is_owner: bool, until_ms: u64, now_ms: u64) -> bool {
    !held || holder_is_owner || until_ms <= now_ms
}

/// Returns the end of a lease taken at `now_ms` for `ttl_ms`. It saturates.
#[must_use]
pub const fn lease_until_ms(now_ms: u64, ttl_ms: u64) -> u64 {
    if now_ms <= u64::MAX - ttl_ms {
        now_ms + ttl_ms
    } else {
        u64::MAX
    }
}

/// Returns the time limit of a token call in a lease of `ttl_ms`: 3/4 of the
/// lease life, rounded up. For `ttl_ms >= 4` the call ends before the lease.
#[must_use]
pub const fn token_call_limit_ms(ttl_ms: u64) -> u64 {
    ttl_ms - ttl_ms / 4
}

/// Returns `true` for an IPv4 address (as `u32`) that is not public unicast.
///
/// The internal networks: "this network" (`0/8`), private, shared (`100.64/10`), loopback,
/// link-local, benchmark (`198.18/15`), multicast, reserved or broadcast
/// (`224/3`).
#[must_use]
pub const fn ipv4_internal(x: u32) -> bool {
    // The Verus proof shows that each mask is the network in the spec.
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

/// Returns the IPv4 address in two IPv6 segments.
#[must_use]
// `u32::from` is not `const`. The body is the same text as in the Verus spec.
#[allow(clippy::cast_lossless)]
pub const fn ipv4_of_segments(hi: u16, lo: u16) -> u32 {
    ((hi as u32) << 16) | (lo as u32)
}

/// Returns `true` for an IPv6 address (as segments) that is not public
/// unicast.
///
/// An address with an IPv4 address in it (mapped, compatible, NAT64
/// or 6to4) uses the IPv4 rule. `::` and `::1` are compatible forms of
/// `0.0.0.0` and `0.0.0.1`. Local NAT64 (`64:ff9b:1::/48`), unique local,
/// link-local, site-local and multicast are internal.
#[must_use]
pub const fn ipv6_internal(s: [u16; 8]) -> bool {
    let first = s[0];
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

/// The class of one upstream attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Return the reply as it is.
    Done,
    /// Wait this many ms, then send again.
    Retry(u64),
    /// Stop. Return the last reply or error.
    GiveUp,
}

/// Retry rules for one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryRule {
    /// Attempts in total. Values above `MAX_ATTEMPTS` count as `MAX_ATTEMPTS`.
    pub max_attempts: u32,
    /// First backoff.
    pub initial_backoff_ms: u64,
    /// Largest wait before a retry.
    pub max_wait_ms: u64,
}

/// Decides the next step after attempt number `attempt` (1-based).
///
/// `opted_in` is `true` when the caller or the provider lists the status.
#[must_use]
pub const fn decide(
    outcome: Outcome,
    attempt: u32,
    idempotent: bool,
    opted_in: bool,
    header_wait_ms: Option<u64>,
    rule: &RetryRule,
) -> Step {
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

/// What San Mateo does with an inbound provider webhook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookCheck {
    /// The signature is present, the secret is set, and both match. Forward.
    Verified,
    /// No signature or no secret, and the integration allows unverified
    /// webhooks. Forward with the unverified flag.
    Unverified,
    /// Refuse the webhook. Forward nothing.
    Reject,
}

/// Decides what to do with an inbound webhook.
///
/// A signature is checkable when the secret is set and the signature is
/// present. A checkable signature must be valid and fresh. Else the
/// webhook goes through only when the integration allows unverified
/// webhooks. A wrong or stale signature never goes through. The Verus spec
/// proves these rules.
// The Verus spec takes five plain bools; a struct would make the spec
// and this mirror differ.
#[allow(clippy::fn_params_excessive_bools)]
#[must_use]
pub const fn webhook_check(
    secret_set: bool,
    signature_present: bool,
    signature_valid: bool,
    fresh: bool,
    allow_unverified: bool,
) -> WebhookCheck {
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

/// Returns `true` when the timestamp `at_ms` of a webhook is at most
/// `tolerance_ms` from `now_ms`, in the past or the future. No overflow.
#[must_use]
pub const fn webhook_fresh(now_ms: u64, at_ms: u64, tolerance_ms: u64) -> bool {
    if now_ms >= at_ms {
        now_ms - at_ms <= tolerance_ms
    } else {
        at_ms - now_ms <= tolerance_ms
    }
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

/// Returns `true` when the granted scope (`g_res`, `g_act`) covers the
/// required scope (`r_res`, `r_act`). Code 0 is the wildcard.
///
/// The resource must match or be the wildcard. The action must match or be
/// the wildcard, and a credentials action also covers its plain action.
/// The Verus spec proves that a scope stays in its resource, that only a
/// credentials scope shows credentials, and that only full access covers
/// a full-access requirement.
#[must_use]
pub const fn scope_grants(g_res: u8, g_act: u8, r_res: u8, r_act: u8) -> bool {
    (g_res == SCOPE_ANY || g_res == r_res)
        && (g_act == SCOPE_ANY
            || g_act == r_act
            || (g_act == ACT_READ_CREDENTIALS && r_act == ACT_READ)
            || (g_act == ACT_LIST_CREDENTIALS && r_act == ACT_LIST))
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

/// Checks one call against one grant and returns a `GRANT_*` verdict.
///
/// `same_end_user` compares the end user of the connection with the end
/// user of the grant. `needs_write` is true for each method other than
/// `GET`, `HEAD` and `OPTIONS`. A `max_uses` of `u64::MAX` is no limit in
/// practice. The Verus spec proves that a grant never reaches a connection
/// of another end user, that a grant with no integration gives no access,
/// that a read grant never writes, and that expiry, exhaustion and
/// revocation are final.
#[must_use]
#[allow(
    clippy::fn_params_excessive_bools,
    clippy::too_many_arguments,
    reason = "the Verus spec states the check over plain values; the body must match it"
)]
pub const fn grant_check(
    revoked: bool,
    now_ms: u64,
    expires_at_ms: u64,
    uses: u64,
    max_uses: u64,
    same_end_user: bool,
    has_integration: bool,
    may_write: bool,
    needs_write: bool,
) -> u8 {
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

/// Returns the narrowed limits of a child grant as (expiry, calls).
///
/// The child gets the earlier expiry, and no more calls than the parent
/// has left. A narrowed grant lists only the integrations that both grants list, with write
/// access only when both have it.
///
/// The Verus spec proves that each call that a narrowed grant allows, its
/// parent allows too.
#[must_use]
pub const fn grant_narrow_limits(
    parent_expires_at_ms: u64,
    parent_left: u64,
    asked_expires_at_ms: u64,
    asked_uses: u64,
) -> (u64, u64) {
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

/// Checks one JWT assertion and returns an `ASSERTION_*` verdict. An
/// ID-JAG (ADR 0021) and a `private_key_jwt` client assertion use it.
///
/// `trusted` is true when the type, the issuer, the key and the signature
/// are good. `audience_ok` and `client_ok` compare the `aud` and the client
/// claims with this server and the client. The caller records the `jti`
/// until `exp_ms` after an accept. The Verus spec proves that an accept
/// needs every condition, that no assertion is accepted at or after its
/// expiry (so a purged `jti` cannot come back), and that an accepted
/// assertion expires before `now + skew + max_life`.
#[must_use]
#[allow(
    clippy::fn_params_excessive_bools,
    clippy::too_many_arguments,
    reason = "the Verus spec states the check over plain values; the body must match it"
)]
pub const fn assertion_check(
    trusted: bool,
    audience_ok: bool,
    client_ok: bool,
    now_ms: u64,
    iat_ms: u64,
    exp_ms: u64,
    max_life_ms: u64,
    skew_ms: u64,
) -> u8 {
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

// ---------------------------------------------------------- call purpose

/// The grant asks for a goal and an intent, and the call has none.
pub const GRANT_NO_PURPOSE: u8 = 7;

/// Checks the purpose of one call against one grant (ADR 0023).
///
/// `needs_purpose` is the `require_purpose` flag of the grant. `has_goal`
/// and `has_intent` are true when the call has the text. The Verus spec
/// proves that a grant that requires a purpose never allows a call without
/// a goal and an intent, and that another grant never refuses one for it.
#[must_use]
pub const fn purpose_check(needs_purpose: bool, has_goal: bool, has_intent: bool) -> u8 {
    if needs_purpose && !(has_goal && has_intent) {
        GRANT_NO_PURPOSE
    } else {
        GRANT_ALLOW
    }
}

/// Returns the `require_purpose` flag of a narrowed grant. The Verus spec
/// proves that a child of a grant that requires a purpose requires it too.
#[must_use]
pub const fn grant_narrow_purpose(parent: bool, asked: bool) -> bool {
    parent || asked
}

// ---------------------------------------------------------- call policy hook

/// The outside policy engine permits the call.
pub const PDP_PERMIT: u8 = 0;
/// The outside policy engine denies the call.
pub const PDP_DENY: u8 = 1;
/// The outside policy engine gave no decision: it failed, timed out, or sent
/// a reply that is not a decision.
pub const PDP_ERROR: u8 = 2;
/// The outside policy engine denies the call (ADR 0049).
pub const GRANT_POLICY_DENIED: u8 = 8;
/// The outside policy engine gave no decision, so the call does not go
/// through (ADR 0049).
pub const GRANT_POLICY_UNAVAILABLE: u8 = 9;

/// Turns the outcome of the call policy hook into a `GRANT_*` verdict
/// (ADR 0049).
///
/// `outcome` is a `PDP_*` value. The hook fails closed: only `PDP_PERMIT`
/// gives `GRANT_ALLOW`. Each other value refuses the call, also a value
/// that this function does not know. The Verus spec proves that the hook
/// allows a call only on a permit, that a deny and an error are different
/// refusals, and that neither is an OCSF Success.
#[must_use]
pub const fn policy_hook_verdict(outcome: u8) -> u8 {
    if outcome == PDP_PERMIT {
        GRANT_ALLOW
    } else if outcome == PDP_DENY {
        GRANT_POLICY_DENIED
    } else {
        GRANT_POLICY_UNAVAILABLE
    }
}

// ------------------------------------------------------------ finer grants

/// The grant does not allow the HTTP method of the call (ADR 0047).
pub const GRANT_METHOD: u8 = 10;
/// No path pattern of the grant matches the path of the call, or the path
/// is not in its plain form (ADR 0047).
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
/// Method bit: each other method. Only a grant with no method list allows
/// it.
pub const METHOD_OTHER: u16 = 128;
/// The method mask of a grant with no method list: each method.
pub const METHODS_ANY: u16 = 255;
/// The method mask of the methods that only read: `GET`, `HEAD` and
/// `OPTIONS`.
pub const METHODS_READ: u16 = 7;

/// Checks the method and the path of one call against one integration of
/// a grant, and returns a `GRANT_*` verdict (ADR 0047).
///
/// `methods` is the method mask of the integration. `method` is the bit of
/// the method of the call: one bit, or 0 for no method. `path_ok` is true
/// when a path pattern of the integration matches the path, or the
/// integration has no path list. The Verus spec proves that an allowed
/// call has its method bit in the mask and a matched path.
#[must_use]
pub const fn grant_detail_check(methods: u16, method: u16, path_ok: bool) -> u8 {
    if method == 0 || methods & method != method {
        GRANT_METHOD
    } else if !path_ok {
        GRANT_PATH
    } else {
        GRANT_ALLOW
    }
}

/// Returns the method mask of a narrowed integration: the methods that
/// both masks allow, and only the read methods when `write` is false.
///
/// `write` is the write access of the narrowed integration. The Verus spec
/// proves that the result allows no method that the parent refuses, and
/// that a read integration names no method that writes.
#[must_use]
pub const fn grant_narrow_methods(parent: u16, asked: u16, write: bool) -> u16 {
    if write {
        parent & asked
    } else {
        parent & asked & METHODS_READ
    }
}

/// Path pattern segment: `*`, one segment of any text.
pub const SEG_ONE: u128 = 0;
/// Path pattern segment: `**`, the rest of the path, empty or not.
pub const SEG_REST: u128 = 1;

/// Returns `true` when the path pattern `pattern` matches the path `path`
/// (ADR 0047).
///
/// Each element is one segment. [`SEG_ONE`] and [`SEG_REST`] are the
/// wildcards. Each other value is the id of one literal segment, and the
/// caller gives equal text the same id. The first [`SEG_REST`] matches the
/// rest of the path.
#[must_use]
pub const fn path_glob_matches(pattern: &[u128], path: &[u128]) -> bool {
    let mut i: usize = 0;
    while i < pattern.len() {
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

/// Returns `true` when the path pattern `parent` matches each path that
/// the path pattern `child` matches. A narrowed grant keeps a child
/// pattern only when a pattern of its parent covers it.
///
/// The check is by segment. A `**` covers the rest. A `*` covers a `*` and
/// a literal. A literal covers the same literal only. The Verus spec
/// proves that a covered pattern matches no path that its cover refuses.
#[must_use]
pub const fn path_glob_covers(parent: &[u128], child: &[u128]) -> bool {
    let mut i: usize = 0;
    while i < parent.len() {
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

/// The join of two segments of path patterns (ADR 0055).
///
/// Two equal segments stay. A `**` wins over each other segment. Two
/// different segments become [`SEG_ONE`]. The Verus spec proves that the
/// join of two patterns of the same length, segment by segment, matches
/// each path that one of the two matches.
#[must_use]
pub const fn path_seg_join(a: u128, b: u128) -> u128 {
    if a == b {
        a
    } else if a == SEG_REST || b == SEG_REST {
        SEG_REST
    } else {
        SEG_ONE
    }
}

/// Checks a tool call against one integration of a grant (ADR 0047).
///
/// `listed` is true when the integration names the tool. A grant with no
/// tool list names no tool. The Verus spec proves that an allowed tool call
/// names a listed tool.
#[must_use]
pub const fn tool_check(listed: bool) -> u8 {
    if listed { GRANT_ALLOW } else { GRANT_TOOL }
}

/// The least time that a call can be older than the start of a rate window
/// and still count in it: 60 seconds.
///
/// A call reads the time before it waits for the grant row, and the clocks
/// of two servers differ. So its time can be before the start of the window
/// that another call opened.
pub const RATE_CLOCK_SLACK_MS: u64 = 60_000;

/// Charges one call against a rate window, and returns `(allowed, start,
/// uses)`: the verdict, and the window after the charge (ADR 0047).
///
/// `has_window` is false before the first call. A window starts at the
/// first call after the last window ended, and holds `calls` calls for
/// `window_ms` milliseconds. A refused charge changes nothing.
///
/// A call can be older than the start of the window: another call overtook
/// it. It counts in that window, and does not open the window again. Only
/// a call that is older than the start by more than one window, and by more
/// than [`RATE_CLOCK_SLACK_MS`], starts a new window: then the clock went
/// back, and a grant must not wait until the clock is at the old time again.
///
/// The Verus spec proves that a window never holds more than `calls`
/// calls, that each allowed call in a running window adds exactly one use,
/// that an overtaken call never moves the start, and that a refusal leaves
/// the window as it is.
#[must_use]
pub const fn rate_window_charge(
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
        (true, start_ms, uses + 1)
    } else {
        (false, start_ms, uses)
    }
}

/// Returns the method mask that the fit of a grant suggests (ADR 0047).
///
/// The result holds the methods of the allowed calls, of those that the
/// grant allows. The Verus spec proves that the fit keeps the method of each counted call,
/// and adds no method.
#[must_use]
pub const fn grant_fit_methods(granted: u16, used: u16) -> u16 {
    granted & used
}

// ---------------------------------------------------------------- read time

/// Shortest time between two writes of the read time (`last_fetched_at`)
/// of a connection: 60 seconds.
pub const READ_TIME_INTERVAL_MS: u64 = 60_000;

/// Returns `true` when a read of a connection must write its read time.
///
/// `has_last` is true when the row has a stored read time, `last_ms`. A
/// read writes when the row has no read time, when the stored time is
/// `interval_ms` or more in the past, or when it is in the future (the
/// clock went back). The Verus spec proves that when a read does not write,
/// the stored time is at most `interval_ms` older than the read.
#[must_use]
pub const fn read_time_due(now_ms: u64, has_last: bool, last_ms: u64, interval_ms: u64) -> bool {
    if !has_last || now_ms < last_ms {
        true
    } else {
        now_ms - last_ms >= interval_ms
    }
}

// --------------------------------------------------------------- pool check

/// The shortest idle time after which the Postgres pool checks a
/// connection with a query before it gives it out: 30 seconds.
pub const POOL_CHECK_IDLE_MS: u64 = 30_000;

/// Returns `true` when the pool must check a connection before it gives it
/// out.
///
/// The connection was idle for `limit_ms` or longer. A busy connection
/// goes out with no check query. The Verus spec proves that a connection
/// with no check was in use less than `limit_ms` ago, and that a limit of 0
/// checks each connection.
#[must_use]
pub const fn pool_check_due(idle_ms: u64, limit_ms: u64) -> bool {
    idle_ms >= limit_ms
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

/// Returns the OCSF `(status_id, severity_id)` of one grant call (ADR 0022).
///
/// `verdict` is the `GRANT_*` verdict. `has_status` is true when the
/// provider replied, with `status`. A call is a Success only when the grant
/// allowed it and the provider replied below 400. A refused call is a
/// Failure of severity Medium. The Verus spec proves that a refused call is
/// never a Success.
#[must_use]
pub const fn ocsf_outcome(verdict: u8, has_status: bool, status: u16) -> (u8, u8) {
    if verdict != GRANT_ALLOW {
        (OCSF_FAILURE, OCSF_MEDIUM)
    } else if has_status && status < 400 {
        (OCSF_SUCCESS, OCSF_INFORMATIONAL)
    } else {
        (OCSF_FAILURE, OCSF_LOW)
    }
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
///
/// `declared` is the set that the function asks for. The result is the
/// part of it that the kind of the function allows. The Verus spec proves
/// that the result holds no capability that the function did not ask for,
/// and that an action never writes records or a checkpoint.
#[must_use]
pub const fn function_grants(is_sync: bool, declared: u8) -> u8 {
    if is_sync {
        declared & FN_SYNC_CAPS
    } else {
        declared & FN_ACTION_CAPS
    }
}

/// Returns `true` when `grants` holds the one capability `cap`. The Verus
/// spec proves that no capability outside `grants` passes.
#[must_use]
pub const fn function_may(grants: u8, cap: u8) -> bool {
    cap != 0 && grants & cap == cap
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

/// Returns the health state of one connection (ADR 0033).
///
/// The worst fact wins: exhausted, then lapsed (`expired` and not
/// `refreshable`), then failing (`attempts` above zero), then expired, then
/// idle. The Verus spec proves that the state is `HEALTH_OK` only when no
/// fact is true, that an exhausted connection is always
/// `HEALTH_EXHAUSTED`, and that `HEALTH_EXPIRED` comes only for a token
/// that a refresh can renew.
#[must_use]
// Each argument is one fact of the row, as in the Verus spec.
#[allow(clippy::fn_params_excessive_bools)]
pub const fn connection_health(
    exhausted: bool,
    attempts: u32,
    expired: bool,
    refreshable: bool,
    idle: bool,
) -> u8 {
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
/// connection exhausted. The Verus spec proves that it is zero exactly
/// when `record_failure` gives an exhausted connection for `attempts`.
#[must_use]
// The body is the same text as in the Verus spec.
#[allow(clippy::implicit_saturating_sub)]
pub const fn failure_days_left(attempts: u32, max_days: u32) -> u32 {
    if attempts >= max_days {
        0
    } else {
        max_days - attempts
    }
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

/// Adds the reply of one check call to the verdict on the credentials of a
/// connection (ADR 0062).
///
/// Start with [`CHECK_UNSUPPORTED`]. A `status` of 0 is a call with no
/// reply. The verdicts are in order: the larger one wins.
///
/// The Verus spec proves, for each list of replies, that the verdict is
/// [`CHECK_REJECTED`] exactly when there is a reply and each one is 401.
/// Thus an outage or a rate limit never asks an end user to reconnect. It
/// is [`CHECK_ACCEPTED`] exactly when one reply is 2xx.
#[must_use]
// The body is the same text as in the Verus spec.
#[allow(clippy::manual_range_contains)]
pub const fn check_verdict(so_far: u8, status: u16) -> u8 {
    let seen = if status >= 200 && status < 300 {
        CHECK_ACCEPTED
    } else if status == 401 {
        CHECK_REJECTED
    } else if status == 403 {
        CHECK_FORBIDDEN
    } else {
        CHECK_UNKNOWN
    };
    if seen > so_far { seen } else { so_far }
}

// ---------------------------------------------------------------- grant fit

/// Grant fit: no past call used the integration. Remove it.
pub const FIT_DROP: u8 = 0;
/// Grant fit: past calls used the integration, but no allowed call wrote.
/// Keep it read only.
pub const FIT_READ: u8 = 1;
/// Grant fit: an allowed call wrote. Keep write access.
pub const FIT_WRITE: u8 = 2;

/// Returns the narrowest access for one integration of a grant from its
/// past calls (ADR 0038). `may_write` is the access of the grant, `calls`
/// the allowed calls and `writes` the allowed calls that need write.
///
/// The Verus spec proves that the fit never adds write access, and that a
/// grant with the fitted access allows each call that the grant allowed.
#[must_use]
pub const fn grant_fit(may_write: bool, calls: u64, writes: u64) -> u8 {
    if calls == 0 && writes == 0 {
        FIT_DROP
    } else if may_write && writes > 0 {
        FIT_WRITE
    } else {
        FIT_READ
    }
}

// ----------------------------------------------------------- grant standing

/// Returns the standing of one grant at `now_ms`: `GRANT_REVOKED`,
/// `GRANT_EXPIRED`, `GRANT_EXHAUSTED` or `GRANT_ALLOW` (ADR 0039). These
/// are the gates of [`grant_check`] that do not look at the call.
///
/// The Verus spec proves that a grant that does not stand refuses each
/// call, and that a grant that stands allows each call that its own list
/// allows.
#[must_use]
pub const fn grant_standing(
    revoked: bool,
    now_ms: u64,
    expires_at_ms: u64,
    uses: u64,
    max_uses: u64,
) -> u8 {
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

/// Returns the standing of a grant in its chain: the standing of the
/// parent chain when it refuses, else the standing of the grant. Root
/// first, as the grant proxy checks the chain (ADR 0039).
///
/// The Verus spec proves that a chain stands only when each of its
/// grants stands.
#[must_use]
pub const fn grant_chain_standing(parent: u8, own: u8) -> u8 {
    if parent == GRANT_ALLOW { own } else { parent }
}

// ------------------------------------------------------------ grant release

/// Returns `true` when the holder of the grant `holder` can release the
/// grant whose chain is `target_chain` (ADR 0040).
///
/// `target_chain` holds the ids of the chain, root first, the grant last.
/// The holder can release its own grant and each grant that was narrowed
/// from it, at any depth: the grants whose chain holds the holder.
///
/// The Verus spec proves that a holder reaches its own grant and each
/// grant below it, and never a grant above it.
#[must_use]
pub const fn grant_release_reaches(target_chain: &[u128], holder: u128) -> bool {
    let mut i: usize = 0;
    while i < target_chain.len() {
        if target_chain[i] == holder {
            return true;
        }
        i += 1;
    }
    false
}

// ------------------------------------------------------------- grant runway

/// Returns the milliseconds until a grant has no calls left, at the rate
/// of a past window: `charged` calls in `span_ms` milliseconds, with
/// `left` calls left (ADR 0042). A zero span counts as 1 ms.
///
/// `0`: no call is left. `u64::MAX`: the calls do not run out at this
/// rate, because the grant has no limit or no call was charged. A
/// forecast that ends is at most `u64::MAX - 1`, so it never reads as no
/// end.
///
/// The Verus spec proves that the forecast never gives more time than the
/// calls left buy at the window rate, that more calls left never give an
/// earlier end, and that a faster rate never gives a later end.
#[must_use]
#[allow(
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    reason = "`u128::from` is not `const`, and the last cast is below `u64::MAX`; the body must match the Verus spec"
)]
pub const fn grant_runway_ms(left: u64, charged: u64, span_ms: u64) -> u64 {
    if left == 0 {
        0
    } else if left == u64::MAX || charged == 0 {
        u64::MAX
    } else {
        let span = if span_ms == 0 { 1 } else { span_ms };
        let t = (left as u128) * (span as u128) / (charged as u128);
        if t >= (u64::MAX as u128) {
            u64::MAX - 1
        } else {
            t as u64
        }
    }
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

/// The verdict of a grant check: the call waits until a person approves it
/// (ADR 0050).
pub const GRANT_APPROVAL_PENDING: u8 = 14;
/// The verdict of a grant check: a person denied the call.
pub const GRANT_APPROVAL_DENIED: u8 = 15;
/// The verdict of a call that San Mateo refuses before the grant check: a
/// goal, an intent, a header or a body that it cannot take (ADR 0023).
pub const GRANT_INVALID_REQUEST: u8 = 16;

/// Returns `true` when a grant with approval mode `mode` holds a call until
/// a person approves it (ADR 0050).
///
/// `needs_write` is true for each method other than `GET`, `HEAD` and
/// `OPTIONS`. A mode above [`APPROVAL_ALL`] counts as [`APPROVAL_ALL`], so
/// a bad value holds each call. The Verus spec proves that a grant with
/// [`APPROVAL_ALL`] holds each call, that a grant with [`APPROVAL_WRITES`]
/// holds each write, and that a stricter mode holds each call that a
/// weaker mode holds.
#[must_use]
pub const fn approval_needed(mode: u8, needs_write: bool) -> bool {
    mode >= APPROVAL_ALL || (mode == APPROVAL_WRITES && needs_write)
}

/// Returns the approval mode of a narrowed grant: the stricter of the mode
/// of the parent and the mode that the child asks for. The Verus spec
/// proves that a child holds each call that its parent holds.
#[must_use]
pub const fn grant_narrow_approval(parent: u8, asked: u8) -> u8 {
    if asked > parent { asked } else { parent }
}

/// Returns `true` when an approval request can still decide a call: it is
/// not used, and its time did not end. A request that is not live does not
/// count, and the next call makes a new one.
#[must_use]
pub const fn approval_live(used: bool, now_ms: u64, expires_at_ms: u64) -> bool {
    !used && now_ms < expires_at_ms
}

/// Returns the earliest creation time of an approval request that can still
/// be live at `now_ms`. `life_ms` is the longest time from the creation of a
/// request to its end.
///
/// A list of the live requests starts here, so it does not read the older
/// ones. The Verus spec proves that no live request is older.
#[must_use]
pub const fn approval_live_since(now_ms: u64, life_ms: u64) -> u64 {
    now_ms.saturating_sub(life_ms)
}

/// Returns the `GRANT_*` verdict of the approval step of one call.
///
/// `needed` comes from [`approval_needed`] over the chain. `live` comes from
/// [`approval_live`] for the newest request of the same call, and is false
/// when there is no request. `state` is the `APPROVAL_*` state of that
/// request. The Verus spec proves that a held call goes through only with a
/// live approved request, so a denial, a pending request, a used approval
/// and an old approval never let a call through. An unknown state counts as
/// a denial.
#[must_use]
pub const fn approval_check(needed: bool, live: bool, state: u8) -> u8 {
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

/// Returns `true` when a person can still decide a request.
///
/// The request must be pending, and its time must not have ended. The Verus
/// spec proves that a decision is final: an approved or a denied request
/// takes no second decision.
#[must_use]
pub const fn approval_decidable(state: u8, now_ms: u64, expires_at_ms: u64) -> bool {
    state == APPROVAL_PENDING && now_ms < expires_at_ms
}

/// Returns the `PRECEDENT_*` verdict of an approval request: what the
/// earlier decisions on like calls say (ADR 0056).
///
/// `approved` and `denied` count the decisions that San Mateo read.
/// `all_approved` and `all_denied` tell that it read each decision of that
/// kind. The Verus spec proves that no number of approvals hides a denial,
/// and that a part of the history never gives [`PRECEDENT_APPROVED`] or
/// [`PRECEDENT_NEW`] when the full history has a denial.
#[must_use]
pub const fn approval_precedent(
    approved: u64,
    denied: u64,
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

/// Returns what one grant loses when an integration is deleted (ADR 0051).
/// `lists_key` tells if the grant lists the integration, and `other_keys`
/// is the number of other integrations that the grant lists.
///
/// The Verus spec proves that a `LOSS_DEAD` grant refuses each call after
/// the delete, and that a `LOSS_NONE` grant allows the same calls as
/// before.
#[must_use]
pub const fn integration_loss(lists_key: bool, other_keys: u64) -> u8 {
    if !lists_key {
        LOSS_NONE
    } else if other_keys > 0 {
        LOSS_NARROWED
    } else {
        LOSS_DEAD
    }
}

/// Delete impact: no connection and no live grant uses the integration.
pub const IMPACT_NONE: u8 = 0;
/// Delete impact: the delete ends connections, and no live grant loses.
pub const IMPACT_ENDS: u8 = 1;
/// Delete impact: a live grant loses the integration.
pub const IMPACT_BREAKS: u8 = 2;

/// Returns the verdict of an integration delete from the number of its
/// `connections` and the number of live `grants` that lose it (ADR 0051).
///
/// The Verus spec proves that the verdict is `IMPACT_NONE` only when
/// nothing uses the integration, and `IMPACT_BREAKS` when a grant loses.
#[must_use]
pub const fn delete_impact(connections: u64, grants: u64) -> u8 {
    if grants > 0 {
        IMPACT_BREAKS
    } else if connections > 0 {
        IMPACT_ENDS
    } else {
        IMPACT_NONE
    }
}

// ------------------------------------------------------------ token exchange

/// Returns the access class of one integration of an exchanged grant
/// (ADR 0048): the lowest of the parent grant, the actor and the request.
///
/// Each argument is a `FIT_*` class: `FIT_DROP` (not listed), `FIT_READ` or
/// `FIT_WRITE`. A missing actor or a missing `scope` passes `FIT_WRITE`, so
/// it limits nothing. The Verus spec proves that the result is at most each
/// argument, so a token exchange never widens the parent grant or the trust
/// of the actor, and that write needs write on all three sides.
#[must_use]
pub const fn exchange_access(parent: u8, actor: u8, asked: u8) -> u8 {
    let pa = if parent < actor { parent } else { actor };
    let r = if pa < asked { pa } else { asked };
    if r > FIT_WRITE { FIT_WRITE } else { r }
}

// ------------------------------------------------------------- agent access

/// Returns the access class that the agents of a person have to one
/// integration, after one more grant that lists it (ADR 0060).
///
/// `so_far` is the `FIT_*` class of the grants before: start with
/// `FIT_DROP`. `standing` is the standing of the grant in its full chain
/// ([`grant_chain_standing`]). `may_write` tells if the grant can send a
/// call that changes something.
///
/// The Verus spec proves that the class over a list of grants never hides
/// one: with `FIT_DROP` each grant of the list refuses each call, and with
/// `FIT_READ` each grant refuses each write.
#[must_use]
pub const fn agent_access(so_far: u8, standing: u8, may_write: bool) -> u8 {
    if standing != GRANT_ALLOW || so_far >= FIT_WRITE {
        so_far
    } else if may_write {
        FIT_WRITE
    } else {
        FIT_READ
    }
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

/// Returns the `REPLY_*` class of the HTTP status of a provider reply (ADR
/// 0070).
#[must_use]
pub const fn reply_class(status: u16) -> u8 {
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

/// Returns the `FAULT_*` scope of a fault of an integration (ADR 0070):
/// `hit` of the `seen` connections have it.
///
/// The Verus spec proves that one connection never makes `FAULT_MOST`, that
/// one more connection with the fault never lowers the scope, and that two
/// faults of one integration are never both `FAULT_MOST`.
#[must_use]
pub const fn fault_scope(seen: u64, hit: u64) -> u8 {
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

// ----------------------------------------------------------- sync rehearsal

/// The rehearsal sends the call.
pub const REHEARSE_SEND: u8 = 0;
/// The rehearsal refuses the call: it can change something.
pub const REHEARSE_WRITE: u8 = 1;
/// The rehearsal refuses the call: it sent its last call.
pub const REHEARSE_LIMIT: u8 = 2;

/// Decides one provider call of a sync rehearsal (ADR 0061).
///
/// `writes` tells if the call can change something. `sent` is the number of
/// calls that the rehearsal sent before, and `max` the most that it sends.
///
/// The Verus spec proves, for each list of calls, that no call that can
/// change something goes out, that at most `max` calls go out, and that a
/// sync with at most `max` calls, all reads, gets each of them.
#[must_use]
pub const fn rehearsal_call(writes: bool, sent: u32, max: u32) -> u8 {
    if writes {
        REHEARSE_WRITE
    } else if sent >= max {
        REHEARSE_LIMIT
    } else {
        REHEARSE_SEND
    }
}

// -------------------------------------------------------- transaction token

/// The longest life of a transaction token: 5 minutes (ADR 0045).
pub const MAX_TXN_TOKEN_TTL_MS: u64 = 300_000;

/// Returns the expiry of a transaction token for a grant call, in ms.
///
/// The token lives `ttl_ms`, at most [`MAX_TXN_TOKEN_TTL_MS`], and never
/// past `chain_expires_at_ms`: the earliest expiry of a grant of the
/// chain (ADR 0045).
///
/// The Verus spec proves that a token never outlives its grant chain,
/// never lives longer than [`MAX_TXN_TOKEN_TTL_MS`], and is still live
/// after `now_ms` when the chain is live and the life is not zero.
#[must_use]
pub const fn txn_token_expiry_ms(now_ms: u64, ttl_ms: u64, chain_expires_at_ms: u64) -> u64 {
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

/// Returns `true` when a transaction token that expires at
/// `expires_at_ms` is live at `now_ms`, as the upstream reads it.
///
/// The `exp` claim holds whole seconds, so the token ends at the start of
/// the second of `expires_at_ms`. The grant proxy asks this before each
/// send, and sends no token that is not live (ADR 0045).
///
/// The Verus spec proves that a token with a life of 1 second or more is
/// live when it is made, until the last part-second of the grant chain.
#[must_use]
pub const fn txn_token_live(now_ms: u64, expires_at_ms: u64) -> bool {
    now_ms / 1000 < expires_at_ms / 1000
}

// ---------------------------------------------------------- security events

/// The verdict of a security event check: the SET is good.
pub const SET_ACCEPT: u8 = 0;
/// The issuer is not trusted, or the type, the key or the signature is
/// wrong.
pub const SET_UNTRUSTED: u8 = 1;
/// The audience is not this receiver.
pub const SET_WRONG_AUDIENCE: u8 = 2;
/// The SET breaks the SET rules of SSF: it has `sub` or `exp`, or it has
/// no `jti` or no single event.
pub const SET_MALFORMED: u8 = 3;
/// The SET is issued after `now`, by more than the clock skew.
pub const SET_NOT_YET_VALID: u8 = 4;
/// The SET is as old as the age limit, or older.
pub const SET_TOO_OLD: u8 = 5;

/// Checks one Security Event Token (RFC 8417) that a transmitter pushes
/// to San Mateo (RFC 8935, ADR 0044) and returns a `SET_*` verdict.
///
/// `trusted` is true when the type, the issuer, the key and the signature
/// are good. `audience_ok` compares `aud` with this receiver.
/// `well_formed` is true when the SET keeps the SET rules of SSF. A SET
/// has no `exp`, so `max_age_ms` limits its age from `iat`. The caller
/// keeps the `jti` until `iat + max_age` after an accept.
///
/// The Verus spec proves that an accept needs every condition, that no
/// SET is accepted at or after `iat + max_age` (so a dropped `jti` cannot
/// come back), and that an accepted SET is issued at most `skew` after
/// `now`.
#[must_use]
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "the Verus spec states the check over plain values; the body must match it"
)]
pub const fn set_check(
    trusted: bool,
    audience_ok: bool,
    well_formed: bool,
    now_ms: u64,
    iat_ms: u64,
    max_age_ms: u64,
    skew_ms: u64,
) -> u8 {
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

// ------------------------------------------------------------------- DPoP

/// The verdict of a DPoP proof check: the proof is good.
pub const DPOP_ACCEPT: u8 = 0;
/// The type, the algorithm, the key or the signature of the proof is wrong.
pub const DPOP_NOT_SIGNED: u8 = 1;
/// The proof names another method or another URL.
pub const DPOP_WRONG_REQUEST: u8 = 2;
/// The proof names another token: its `ath` is not the hash of the token.
pub const DPOP_WRONG_TOKEN: u8 = 3;
/// The proof is issued after `now`, by more than the clock skew.
pub const DPOP_NOT_YET_VALID: u8 = 4;
/// The proof is older than the limit.
pub const DPOP_TOO_OLD: u8 = 5;

/// The longest age of a DPoP proof: 2 minutes. The store keeps each
/// `jti` this long after its `iat`.
pub const DPOP_MAX_AGE_MS: u64 = 120_000;
/// The clock skew that a DPoP proof can have: 30 seconds.
pub const DPOP_SKEW_MS: u64 = 30_000;

/// Checks one DPoP proof (RFC 9449) and returns a `DPOP_*` verdict.
///
/// `signed` is true when the type is `dpop+jwt`, the algorithm is RS256 or
/// ES256, the header has a public key and the key checks the signature.
/// `request_ok` compares `htm` and `htu` with the request. `token_ok`
/// compares `ath` with the hash of the token. The caller records the `jti`
/// until `iat_ms + max_age_ms` after an accept. The Verus spec proves that
/// an accept needs every condition, and that no proof is accepted at or
/// after `iat_ms + max_age_ms` (so a purged `jti` cannot come back).
#[must_use]
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "the Verus spec states the check over plain values; the body must match it"
)]
pub const fn dpop_proof_check(
    signed: bool,
    request_ok: bool,
    token_ok: bool,
    now_ms: u64,
    iat_ms: u64,
    max_age_ms: u64,
    skew_ms: u64,
) -> u8 {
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

/// The verdict of a sender check: the holder may use the grant.
pub const SENDER_ALLOW: u8 = 0;
/// The grant requires DPoP, and the request has no DPoP proof.
pub const SENDER_NEEDS_DPOP: u8 = 1;
/// The DPoP proof is not good.
pub const SENDER_BAD_PROOF: u8 = 2;
/// The DPoP proof is signed with another key than the key of the grant.
pub const SENDER_WRONG_KEY: u8 = 3;
/// The holder may use the grant, and the grant is bound to the key of the
/// proof now. The caller binds it with a compare-and-swap.
pub const SENDER_BIND: u8 = 4;
/// The request uses the DPoP scheme, and the grant does not require DPoP.
pub const SENDER_NOT_BOUND: u8 = 5;

/// Checks the sender of one grant request and returns a `SENDER_*`
/// verdict (ADR 0046).
///
/// `required` is true for a grant that requires DPoP. `bound` is true
/// when the grant has a key thumbprint. `dpop_scheme` is true for
/// `Authorization: DPoP`. `proof_ok` is true when a proof is present and
/// [`dpop_proof_check`] accepts it and its `jti` is new. `key_match`
/// compares the thumbprint of the proof key with the key of the grant.
///
/// The Verus spec proves that a grant that requires DPoP never allows a
/// bearer request, that each allow of such a grant needs a good proof with
/// the key of the grant, that a bind needs a good proof and a grant with
/// no key, and that a grant that does not require DPoP takes bearer
/// requests only.
#[must_use]
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "the Verus spec states the check over plain values; the body must match it"
)]
pub const fn sender_check(
    required: bool,
    bound: bool,
    dpop_scheme: bool,
    proof_ok: bool,
    key_match: bool,
) -> u8 {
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

/// Returns the `require_dpop` flag of a narrowed grant. A child of a grant
/// that requires DPoP requires it too.
#[must_use]
pub const fn grant_narrow_dpop(parent: bool, asked: bool) -> bool {
    parent || asked
}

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
///
/// `sealed` is the number of stored values that name the key.
#[must_use]
pub const fn key_state(in_ring: bool, active: bool, lookup: bool, sealed: u64) -> u8 {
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

/// Returns the verdict of a new catalog for one provider in use, the worst
/// fact first (ADR 0054).
///
/// `gone`: the new catalog has no such provider. `egress`: a host that the
/// old entry did not have gets a secret, the tokens or the end user.
/// `mode`: the auth mode changes. `changed`: a field changes.
///
/// The Verus spec proves that a new host is never rated below
/// `CATALOG_EGRESS`, that `CATALOG_SAME` comes only when no fact is true,
/// and that [`catalog_blocks`] blocks exactly `gone`, `egress` and `mode`.
#[must_use]
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "each bool is one fact of the diff; the body must match the Verus spec"
)]
pub const fn catalog_change(gone: bool, egress: bool, mode: bool, changed: bool) -> u8 {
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

/// Returns `true` when a verdict of [`catalog_change`] must stop the new
/// catalog until a person reads it (ADR 0054).
#[must_use]
pub const fn catalog_blocks(verdict: u8) -> bool {
    verdict >= CATALOG_BREAKS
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

/// Returns `true` when a callback comes from the authorization server of
/// its flow, as far as `iss` tells (RFC 9207, ADR 0064).
///
/// `supported`: the server says that it always sends `iss`. `present`: the
/// callback has one. `equal`: it is the issuer of the flow.
#[must_use]
pub const fn iss_accepted(supported: bool, present: bool, equal: bool) -> bool {
    if present { equal } else { !supported }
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

/// Checks a token reply of an AT Protocol server, and returns an
/// `ATPROTO_*` verdict (ADR 0066).
///
/// `dpop`: the token is bound to the key of the connection. `scope`: the
/// token has the `atproto` scope. `expected`: the flow or the connection has
/// an account already. `same_account`: the token is for that account.
/// `own_server`: the identity of the account names this server.
#[must_use]
#[allow(
    clippy::fn_params_excessive_bools,
    clippy::if_not_else,
    reason = "the Verus spec states the check over plain values; the body must match it"
)]
pub const fn atproto_session_check(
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

/// Chooses the client of a flow with an authorization server that San Mateo
/// discovered, and returns an `OAUTH_CLIENT_*` value (ADR 0064).
///
/// `registered`: the integration has a client. `issuer_match`: that client
/// belongs to this server. `document`: the server reads client documents
/// and San Mateo can publish one. `dynamic_on`: the integration permits
/// dynamic registration. `dynamic_offered`: the server has it.
#[must_use]
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "the Verus spec states the choice over plain values; the body must match it"
)]
pub const fn oauth_client_choice(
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

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Returns the body of `pub fn name` with no comments and no white space.
    /// In the spec, the body starts at a line with only `{` (after `ensures`).
    /// Removes `/* ... */` comments.
    fn strip_block_comments(text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(at) = rest.find("/*") {
            out.push_str(&rest[..at]);
            rest = rest[at..]
                .find("*/")
                .map_or("", |end| &rest[at + end + 2..]);
        }
        out.push_str(rest);
        out
    }

    /// Returns each `pub const NAME: T = V;` line, with no spaces.
    fn constants(text: &str) -> std::collections::BTreeMap<String, String> {
        text.lines()
            .filter_map(|l| l.trim().strip_prefix("pub const "))
            .filter(|l| !l.contains("fn "))
            .filter_map(|l| {
                let (name, rest) = l.split_once(':')?;
                Some((
                    name.trim().to_owned(),
                    rest.chars().filter(|c| !c.is_whitespace()).collect(),
                ))
            })
            .collect()
    }

    /// Returns the index after the group that opens at `open` (a `(` or `{`).
    fn group_end(text: &str, open: usize) -> usize {
        let (o, c) = if text[open..].starts_with('(') {
            ('(', ')')
        } else {
            ('{', '}')
        };
        let mut depth = 0_i32;
        for (i, ch) in text[open..].char_indices() {
            if ch == o {
                depth += 1;
            } else if ch == c {
                depth -= 1;
                if depth == 0 {
                    return open + i + 1;
                }
            }
        }
        text.len()
    }

    /// Removes the Verus proof code from a body: `proof { .. }` blocks,
    /// `assert(..);` and `assert(..) by (..);` statements, and the
    /// `invariant` and `decreases` clauses of a loop.
    fn strip_verus(text: &str) -> String {
        let mut out = text.to_owned();
        while let Some(at) = out.find("proof {") {
            let end = group_end(&out, at + "proof ".len());
            out.replace_range(at..end, "");
        }
        while let Some(at) = out.find("assert(") {
            let mut end = group_end(&out, at + "assert".len());
            let rest = out[end..].trim_start();
            if let Some(by) = rest.strip_prefix("by") {
                let open = out.len() - by.trim_start().len();
                end = group_end(&out, open);
            }
            let rest = out[end..].trim_start();
            if rest.starts_with(';') {
                end = out.len() - rest.len() + 1;
            }
            out.replace_range(at..end, "");
        }
        let mut kept = Vec::new();
        let mut in_clauses = false;
        for line in out.lines() {
            let t = line.trim();
            if t == "invariant" {
                in_clauses = true;
            } else if in_clauses && t == "{" {
                in_clauses = false;
                kept.push(line);
            } else if !in_clauses {
                kept.push(line);
            }
        }
        kept.join("\n")
    }

    fn body(text: &str, name: &str, spec: bool) -> String {
        let at = text
            .find(&format!("pub fn {name}("))
            .or_else(|| text.find(&format!("pub const fn {name}(")))
            .unwrap_or_else(|| panic!("no fn {name}"));
        let open = if spec { "\n{\n" } else { " {\n" };
        let start = at
            + text[at..]
                .find(open)
                .unwrap_or_else(|| panic!("no body for {name}"))
            + open.len();
        let mut depth = 1_i32;
        let mut end = text.len();
        for (i, c) in text[start..].char_indices() {
            match c {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = start + i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let text = strip_block_comments(&text[start..end])
            .lines()
            .map(|l| l.split("//").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n");
        let text = if spec { strip_verus(&text) } else { text };
        text.chars().filter(|c| !c.is_whitespace()).collect()
    }

    #[test]
    fn set_checks_give_the_first_failed_rule() {
        let (now, skew, age) = (1_000_000, 60_000, 86_400_000);
        assert_eq!(set_check(true, true, true, now, now, age, skew), SET_ACCEPT);
        assert_eq!(
            set_check(false, false, false, now, now, age, skew),
            SET_UNTRUSTED
        );
        assert_eq!(
            set_check(true, false, false, now, now, age, skew),
            SET_WRONG_AUDIENCE
        );
        assert_eq!(
            set_check(true, true, false, now, now, age, skew),
            SET_MALFORMED
        );
        assert_eq!(
            set_check(true, true, true, now, now + skew, age, skew),
            SET_ACCEPT
        );
        assert_eq!(
            set_check(true, true, true, now, now + skew + 1, age, skew),
            SET_NOT_YET_VALID
        );
        let old = now + age;
        assert_eq!(
            set_check(true, true, true, old - 1, now, age, skew),
            SET_ACCEPT
        );
        assert_eq!(
            set_check(true, true, true, old, now, age, skew),
            SET_TOO_OLD
        );
        assert_eq!(set_check(true, true, true, 0, 0, 0, 0), SET_TOO_OLD);
    }

    #[test]
    fn webhook_checks() {
        use WebhookCheck::{Reject, Unverified, Verified};
        for allow in [false, true] {
            assert_eq!(webhook_check(true, true, true, true, allow), Verified);
            assert_eq!(webhook_check(true, true, false, true, allow), Reject);
            assert_eq!(webhook_check(true, true, true, false, allow), Reject);
            let open = if allow { Unverified } else { Reject };
            assert_eq!(webhook_check(true, false, false, false, allow), open);
            assert_eq!(webhook_check(false, true, true, true, allow), open);
            assert_eq!(webhook_check(false, false, false, false, allow), open);
        }
        assert!(webhook_fresh(1_000, 700, 300));
        assert!(!webhook_fresh(1_000, 699, 300));
        assert!(webhook_fresh(700, 1_000, 300));
        assert!(!webhook_fresh(699, 1_000, 300));
        assert!(webhook_fresh(u64::MAX, 0, u64::MAX));
        assert!(!webhook_fresh(0, u64::MAX, 5));
    }

    #[test]
    fn scope_grant_rules() {
        const CONN: u8 = 2;
        const INTEG: u8 = 1;
        const CREATE: u8 = 5;
        // Same resource and action.
        assert!(scope_grants(CONN, ACT_READ, CONN, ACT_READ));
        // Credentials scopes cover the plain action, not the reverse.
        assert!(scope_grants(CONN, ACT_READ_CREDENTIALS, CONN, ACT_READ));
        assert!(!scope_grants(CONN, ACT_READ, CONN, ACT_READ_CREDENTIALS));
        assert!(scope_grants(CONN, ACT_LIST_CREDENTIALS, CONN, ACT_LIST));
        assert!(!scope_grants(CONN, ACT_LIST, CONN, ACT_LIST_CREDENTIALS));
        assert!(!scope_grants(CONN, ACT_READ_CREDENTIALS, CONN, ACT_LIST));
        // Another resource never.
        assert!(!scope_grants(INTEG, ACT_READ, CONN, ACT_READ));
        assert!(!scope_grants(INTEG, SCOPE_ANY, CONN, CREATE));
        // Wildcards.
        assert!(scope_grants(CONN, SCOPE_ANY, CONN, CREATE));
        assert!(scope_grants(SCOPE_ANY, SCOPE_ANY, CONN, CREATE));
        assert!(scope_grants(SCOPE_ANY, SCOPE_ANY, SCOPE_ANY, SCOPE_ANY));
        assert!(!scope_grants(CONN, SCOPE_ANY, SCOPE_ANY, SCOPE_ANY));
        assert!(!scope_grants(SCOPE_ANY, ACT_READ, SCOPE_ANY, SCOPE_ANY));
    }

    #[test]
    fn grant_check_refuses_each_case_in_order() {
        let now = 1_700_000_000_000_u64;
        let exp = now + 60_000;
        let ok = |w: bool, nw: bool| grant_check(false, now, exp, 0, 10, true, true, w, nw);
        assert_eq!(ok(false, false), GRANT_ALLOW);
        assert_eq!(ok(true, true), GRANT_ALLOW);
        assert_eq!(ok(false, true), GRANT_READ_ONLY);
        assert_eq!(
            grant_check(true, now, exp, 0, 10, false, false, false, true),
            GRANT_REVOKED
        );
        assert_eq!(
            grant_check(false, exp, exp, 0, 10, true, true, true, false),
            GRANT_EXPIRED
        );
        assert_eq!(
            grant_check(false, now, exp, 0, 10, false, true, true, false),
            GRANT_OTHER_END_USER
        );
        assert_eq!(
            grant_check(false, now, exp, 0, 10, true, false, true, false),
            GRANT_NO_INTEGRATION
        );
        assert_eq!(
            grant_check(false, now, exp, 10, 10, true, true, true, false),
            GRANT_EXHAUSTED
        );
        assert_eq!(
            grant_check(false, now, exp, 9, 10, true, true, true, false),
            GRANT_ALLOW
        );
    }

    #[test]
    fn ocsf_outcomes() {
        assert_eq!(
            ocsf_outcome(GRANT_ALLOW, true, 200),
            (OCSF_SUCCESS, OCSF_INFORMATIONAL)
        );
        assert_eq!(
            ocsf_outcome(GRANT_ALLOW, true, 399),
            (OCSF_SUCCESS, OCSF_INFORMATIONAL)
        );
        assert_eq!(
            ocsf_outcome(GRANT_ALLOW, true, 400),
            (OCSF_FAILURE, OCSF_LOW)
        );
        assert_eq!(
            ocsf_outcome(GRANT_ALLOW, false, 0),
            (OCSF_FAILURE, OCSF_LOW)
        );
        for v in [
            GRANT_REVOKED,
            GRANT_EXPIRED,
            GRANT_READ_ONLY,
            GRANT_EXHAUSTED,
            GRANT_INVALID_REQUEST,
        ] {
            assert_eq!(ocsf_outcome(v, true, 200), (OCSF_FAILURE, OCSF_MEDIUM));
        }
    }

    #[test]
    fn exchange_access_is_the_lowest_class() {
        assert_eq!(exchange_access(FIT_WRITE, FIT_WRITE, FIT_WRITE), FIT_WRITE);
        assert_eq!(exchange_access(FIT_WRITE, FIT_READ, FIT_WRITE), FIT_READ);
        assert_eq!(exchange_access(FIT_READ, FIT_WRITE, FIT_WRITE), FIT_READ);
        assert_eq!(exchange_access(FIT_WRITE, FIT_WRITE, FIT_DROP), FIT_DROP);
        assert_eq!(exchange_access(FIT_DROP, FIT_WRITE, FIT_WRITE), FIT_DROP);
        assert_eq!(exchange_access(u8::MAX, u8::MAX, u8::MAX), FIT_WRITE);
    }

    proptest! {
        #[test]
        fn exchange_access_never_widens(p in 0u8..=3, a in 0u8..=3, q in 0u8..=3) {
            let r = exchange_access(p, a, q);
            prop_assert!(r <= p && r <= a && r <= q && r <= FIT_WRITE);
            if r == FIT_WRITE {
                prop_assert!(p >= FIT_WRITE && a >= FIT_WRITE && q >= FIT_WRITE);
            }
        }
    }

    #[test]
    fn grant_fit_rules() {
        assert_eq!(grant_fit(true, 0, 0), FIT_DROP);
        assert_eq!(grant_fit(false, 0, 0), FIT_DROP);
        assert_eq!(grant_fit(true, 3, 0), FIT_READ);
        assert_eq!(grant_fit(false, 3, 0), FIT_READ);
        assert_eq!(grant_fit(true, 3, 1), FIT_WRITE);
        // A read grant never gets write, also with a bad count.
        assert_eq!(grant_fit(false, 3, 1), FIT_READ);
        assert_eq!(grant_fit(false, 0, 1), FIT_READ);
    }

    proptest! {
        #[test]
        fn grant_fit_keeps_each_allowed_call(
            may_write in any::<bool>(),
            needs_write in any::<bool>(),
            calls in 1_u64..1_000,
            writes in 0_u64..1_000,
        ) {
            // An allowed call: the grant lists the integration, and a write
            // needs write access.
            prop_assume!(!needs_write || may_write);
            prop_assume!(!needs_write || writes > 0);
            let f = grant_fit(may_write, calls, writes);
            let before = grant_check(false, 0, 1, 0, 1, true, true, may_write, needs_write);
            let after = grant_check(false, 0, 1, 0, 1, true, f != FIT_DROP, f == FIT_WRITE, needs_write);
            prop_assert_eq!(before, GRANT_ALLOW);
            prop_assert_eq!(after, GRANT_ALLOW);
            prop_assert!(f != FIT_WRITE || may_write, "the fit never adds write");
        }
    }

    #[test]
    fn grant_standing_rules() {
        assert_eq!(grant_standing(false, 0, 1, 0, 1), GRANT_ALLOW);
        assert_eq!(grant_standing(true, 0, 1, 0, 1), GRANT_REVOKED);
        assert_eq!(grant_standing(true, 5, 1, 9, 1), GRANT_REVOKED);
        assert_eq!(grant_standing(false, 1, 1, 0, 1), GRANT_EXPIRED);
        assert_eq!(grant_standing(false, 2, 1, 9, 1), GRANT_EXPIRED);
        assert_eq!(grant_standing(false, 0, 1, 1, 1), GRANT_EXHAUSTED);
        assert_eq!(grant_standing(false, 0, 1, 0, 0), GRANT_EXHAUSTED);
        assert_eq!(grant_standing(false, 0, u64::MAX, 7, u64::MAX), GRANT_ALLOW);
        assert_eq!(grant_chain_standing(GRANT_ALLOW, GRANT_ALLOW), GRANT_ALLOW);
        assert_eq!(
            grant_chain_standing(GRANT_ALLOW, GRANT_EXPIRED),
            GRANT_EXPIRED
        );
        assert_eq!(
            grant_chain_standing(GRANT_EXHAUSTED, GRANT_ALLOW),
            GRANT_EXHAUSTED
        );
        assert_eq!(
            grant_chain_standing(GRANT_REVOKED, GRANT_EXPIRED),
            GRANT_REVOKED
        );
    }

    #[test]
    fn grant_release_reaches_the_holder_and_below_only() {
        // root 1 -> 2 -> 3; 4 is a sibling of 2.
        assert!(grant_release_reaches(&[1, 2], 2), "the holder itself");
        assert!(grant_release_reaches(&[1, 2, 3], 2), "a child");
        assert!(grant_release_reaches(&[1, 2, 3], 1), "a grandchild");
        assert!(!grant_release_reaches(&[1], 2), "the parent");
        assert!(!grant_release_reaches(&[1, 4], 2), "a sibling");
        assert!(!grant_release_reaches(&[5], 2), "another root");
        assert!(!grant_release_reaches(&[], 2), "no chain");
        assert!(grant_release_reaches(&[u128::MAX], u128::MAX));
    }

    #[test]
    fn grant_runway_forecasts_the_end_of_the_calls() {
        // 10 calls left, 5 calls in one hour: two hours left.
        assert_eq!(grant_runway_ms(10, 5, 3_600_000), 7_200_000);
        assert_eq!(grant_runway_ms(0, 5, 3_600_000), 0, "no call left");
        assert_eq!(grant_runway_ms(0, 0, 3_600_000), 0, "no call left, idle");
        assert_eq!(grant_runway_ms(u64::MAX, 5, 1), u64::MAX, "no limit");
        assert_eq!(grant_runway_ms(10, 0, 3_600_000), u64::MAX, "no call");
        assert_eq!(grant_runway_ms(3, 2, 0), 1, "a zero span is 1 ms");
        assert_eq!(grant_runway_ms(1, 1_000, 10), 0, "a fast burn rounds down");
        assert_eq!(
            grant_runway_ms(u64::MAX - 1, 1, u64::MAX),
            u64::MAX - 1,
            "a finite forecast never reads as no end"
        );
    }

    #[test]
    fn iss_is_required_only_from_a_server_that_sends_it() {
        assert!(iss_accepted(true, true, true));
        assert!(!iss_accepted(true, true, false));
        assert!(!iss_accepted(true, false, false));
        assert!(iss_accepted(false, false, false));
        assert!(iss_accepted(false, true, true));
        assert!(!iss_accepted(false, true, false));
    }

    #[test]
    fn atproto_session_check_accepts_only_the_right_account_of_its_server() {
        for bits in 0..32_u8 {
            let b = |i: u8| bits & (1 << i) != 0;
            let (dpop, scope, expected, same, own) = (b(0), b(1), b(2), b(3), b(4));
            let verdict = atproto_session_check(dpop, scope, expected, same, own);
            let good = dpop && scope && own && (same || !expected);
            assert_eq!(verdict == ATPROTO_ACCEPT, good, "{bits:05b}");
        }
        let c = atproto_session_check;
        assert_eq!(c(false, false, true, false, false), ATPROTO_NOT_DPOP);
        assert_eq!(c(true, false, true, false, false), ATPROTO_NO_SCOPE);
        assert_eq!(c(true, true, true, false, false), ATPROTO_WRONG_ACCOUNT);
        assert_eq!(c(true, true, false, false, false), ATPROTO_WRONG_SERVER);
    }

    #[test]
    fn oauth_client_choice_cases() {
        let c = oauth_client_choice;
        assert_eq!(c(true, true, true, true, true), OAUTH_CLIENT_REGISTERED);
        assert_eq!(c(true, false, true, true, true), OAUTH_CLIENT_WRONG_ISSUER);
        assert_eq!(c(false, false, true, true, true), OAUTH_CLIENT_DOCUMENT);
        assert_eq!(c(false, false, false, true, true), OAUTH_CLIENT_DYNAMIC);
        assert_eq!(c(false, false, false, false, true), OAUTH_CLIENT_NONE);
        assert_eq!(c(false, false, false, true, false), OAUTH_CLIENT_NONE);
    }

    #[test]
    fn catalog_change_rates_the_worst_fact_first() {
        assert_eq!(catalog_change(false, false, false, false), CATALOG_SAME);
        assert_eq!(catalog_change(false, false, false, true), CATALOG_CHANGED);
        assert_eq!(catalog_change(false, false, true, true), CATALOG_BREAKS);
        assert_eq!(catalog_change(false, true, true, true), CATALOG_EGRESS);
        assert_eq!(catalog_change(false, true, false, false), CATALOG_EGRESS);
        assert_eq!(catalog_change(true, true, true, true), CATALOG_GONE);
        assert!(!catalog_blocks(CATALOG_SAME));
        assert!(!catalog_blocks(CATALOG_CHANGED));
        assert!(catalog_blocks(CATALOG_BREAKS));
        assert!(catalog_blocks(CATALOG_EGRESS));
        assert!(catalog_blocks(CATALOG_GONE));
    }

    proptest! {
        #[test]
        fn catalog_change_blocks_exactly_the_dangerous_facts(
            gone: bool, egress: bool, mode: bool, changed: bool,
        ) {
            let v = catalog_change(gone, egress, mode, changed);
            prop_assert_eq!(catalog_blocks(v), gone || egress || mode);
            prop_assert_eq!(v == CATALOG_SAME, !(gone || egress || mode || changed));
            if egress && !gone {
                prop_assert_eq!(v, CATALOG_EGRESS);
            }
        }
    }

    proptest! {
        #[test]
        fn grant_runway_never_gives_more_time_than_the_calls_left_buy(
            left in 1_u64..u64::MAX,
            charged in 1_u64..,
            span: u64,
        ) {
            let r = grant_runway_ms(left, charged, span);
            prop_assert!(r < u64::MAX);
            let span = u128::from(span.max(1));
            prop_assert!(u128::from(r) * u128::from(charged) <= u128::from(left) * span);
        }

        #[test]
        fn grant_runway_is_monotonic(
            a: u64, b: u64, c1: u64, c2: u64, span: u64,
        ) {
            let (lo, hi) = (a.min(b), a.max(b));
            prop_assert!(grant_runway_ms(lo, c1, span) <= grant_runway_ms(hi, c1, span));
            let (slow, fast) = (c1.min(c2), c1.max(c2));
            if slow > 0 {
                prop_assert!(grant_runway_ms(a, fast, span) <= grant_runway_ms(a, slow, span));
            }
        }
    }

    proptest! {
        #[test]
        fn release_reaches_each_extension_and_no_strict_prefix(
            chain in proptest::collection::vec(any::<u128>(), 1..9),
            below in proptest::collection::vec(any::<u128>(), 0..4),
        ) {
            let mut unique = chain.clone();
            unique.sort_unstable();
            unique.dedup();
            prop_assume!(unique.len() == chain.len());
            let holder = chain[chain.len() - 1];
            let mut target = chain.clone();
            target.extend(&below);
            prop_assert!(grant_release_reaches(&target, holder));
            for cut in 0..chain.len() {
                prop_assert!(!grant_release_reaches(&chain[..cut], holder));
            }
        }
    }

    proptest! {
        #[test]
        fn grant_standing_is_the_verdict_of_each_listed_call(
            revoked in any::<bool>(),
            now in 0_u64..10,
            expires_at in 0_u64..10,
            uses in 0_u64..10,
            max_uses in 0_u64..10,
            may_write in any::<bool>(),
            needs_write in any::<bool>(),
        ) {
            prop_assume!(may_write || !needs_write);
            let s = grant_standing(revoked, now, expires_at, uses, max_uses);
            let c = grant_check(revoked, now, expires_at, uses, max_uses, true, true, may_write, needs_write);
            prop_assert_eq!(s, c);
        }

        #[test]
        fn a_grant_that_does_not_stand_refuses_each_call(
            revoked in any::<bool>(),
            now in 0_u64..10,
            expires_at in 0_u64..10,
            uses in 0_u64..10,
            max_uses in 0_u64..10,
            same in any::<bool>(),
            listed in any::<bool>(),
            may_write in any::<bool>(),
            needs_write in any::<bool>(),
        ) {
            prop_assume!(grant_standing(revoked, now, expires_at, uses, max_uses) != GRANT_ALLOW);
            let c = grant_check(revoked, now, expires_at, uses, max_uses, same, listed, may_write, needs_write);
            prop_assert_ne!(c, GRANT_ALLOW);
        }
    }

    #[test]
    fn precedent_rules() {
        assert_eq!(approval_precedent(0, 0, true, true), PRECEDENT_NEW);
        assert_eq!(approval_precedent(3, 0, true, true), PRECEDENT_APPROVED);
        assert_eq!(approval_precedent(3, 0, false, true), PRECEDENT_APPROVED);
        // A denial counts, also beside many approvals.
        assert_eq!(approval_precedent(900, 1, false, false), PRECEDENT_DENIED);
        // A denial can be in the part that nobody read.
        assert_eq!(approval_precedent(3, 0, true, false), PRECEDENT_UNKNOWN);
        assert_eq!(approval_precedent(0, 0, false, true), PRECEDENT_UNKNOWN);
    }

    #[test]
    fn approval_rules() {
        // The mode decides which calls wait.
        assert!(!approval_needed(APPROVAL_NONE, true));
        assert!(!approval_needed(APPROVAL_WRITES, false));
        assert!(approval_needed(APPROVAL_WRITES, true));
        assert!(approval_needed(APPROVAL_ALL, false));
        // A bad mode holds each call.
        assert!(approval_needed(7, false));
        // A child takes the stricter mode.
        assert_eq!(
            grant_narrow_approval(APPROVAL_WRITES, APPROVAL_NONE),
            APPROVAL_WRITES
        );
        assert_eq!(
            grant_narrow_approval(APPROVAL_NONE, APPROVAL_ALL),
            APPROVAL_ALL
        );
        // A request is live until it is used or its time ends.
        assert!(approval_live(false, 9, 10));
        assert!(!approval_live(false, 10, 10));
        assert!(!approval_live(true, 9, 10));
        // A live request is not older than the longest life.
        assert_eq!(approval_live_since(100, 30), 70);
        assert_eq!(approval_live_since(100, 101), 0);
        assert_eq!(approval_live_since(100, u64::MAX), 0);
        // Only a live approved request lets a held call through.
        assert_eq!(approval_check(false, false, APPROVAL_DENIED), GRANT_ALLOW);
        assert_eq!(approval_check(true, true, APPROVAL_APPROVED), GRANT_ALLOW);
        assert_eq!(
            approval_check(true, false, APPROVAL_APPROVED),
            GRANT_APPROVAL_PENDING
        );
        assert_eq!(
            approval_check(true, true, APPROVAL_PENDING),
            GRANT_APPROVAL_PENDING
        );
        assert_eq!(
            approval_check(true, true, APPROVAL_DENIED),
            GRANT_APPROVAL_DENIED
        );
        assert_eq!(approval_check(true, true, 42), GRANT_APPROVAL_DENIED);
        // A decision is final.
        assert!(approval_decidable(APPROVAL_PENDING, 9, 10));
        assert!(!approval_decidable(APPROVAL_PENDING, 10, 10));
        assert!(!approval_decidable(APPROVAL_APPROVED, 9, 10));
        assert!(!approval_decidable(APPROVAL_DENIED, 9, 10));
    }

    proptest! {
        #[test]
        fn a_held_call_goes_only_with_a_live_approval(
            mode in 0u8..5, write: bool, used: bool, now: u64, exp: u64, state in 0u8..4,
        ) {
            let needed = approval_needed(mode, write);
            let live = approval_live(used, now, exp);
            if needed && approval_check(needed, live, state) == GRANT_ALLOW {
                prop_assert!(!used && now < exp && state == APPROVAL_APPROVED);
            }
        }

        #[test]
        fn a_child_holds_what_its_parent_holds(parent in 0u8..5, asked in 0u8..5, write: bool) {
            if approval_needed(parent, write) {
                prop_assert!(approval_needed(grant_narrow_approval(parent, asked), write));
            }
        }
    }

    #[test]
    fn purpose_rules() {
        assert_eq!(purpose_check(false, false, false), GRANT_ALLOW);
        assert_eq!(purpose_check(true, true, true), GRANT_ALLOW);
        assert_eq!(purpose_check(true, true, false), GRANT_NO_PURPOSE);
        assert_eq!(purpose_check(true, false, true), GRANT_NO_PURPOSE);
        assert_eq!(purpose_check(true, false, false), GRANT_NO_PURPOSE);
        assert!(grant_narrow_purpose(true, false));
        assert!(grant_narrow_purpose(false, true));
        assert!(!grant_narrow_purpose(false, false));
        assert_eq!(
            ocsf_outcome(GRANT_NO_PURPOSE, false, 0),
            (OCSF_FAILURE, OCSF_MEDIUM)
        );
    }

    #[test]
    fn the_policy_hook_fails_closed() {
        assert_eq!(policy_hook_verdict(PDP_PERMIT), GRANT_ALLOW);
        assert_eq!(policy_hook_verdict(PDP_DENY), GRANT_POLICY_DENIED);
        assert_eq!(policy_hook_verdict(PDP_ERROR), GRANT_POLICY_UNAVAILABLE);
        for v in 3..=u8::MAX {
            assert_eq!(policy_hook_verdict(v), GRANT_POLICY_UNAVAILABLE, "{v}");
        }
        for v in [GRANT_POLICY_DENIED, GRANT_POLICY_UNAVAILABLE] {
            assert_eq!(ocsf_outcome(v, false, 0), (OCSF_FAILURE, OCSF_MEDIUM));
        }
    }

    #[test]
    fn assertion_verdicts_come_in_order() {
        let c = |t, a, cl, now, iat, exp| assertion_check(t, a, cl, now, iat, exp, 300, 60);
        assert_eq!(c(true, true, true, 1000, 1000, 1200), ASSERTION_ACCEPT);
        assert_eq!(
            c(false, false, false, 1000, 1000, 1200),
            ASSERTION_UNTRUSTED
        );
        assert_eq!(
            c(true, false, false, 1000, 1000, 1200),
            ASSERTION_WRONG_AUDIENCE
        );
        assert_eq!(
            c(true, true, false, 1000, 1000, 1200),
            ASSERTION_WRONG_CLIENT
        );
        // Sixty milliseconds of skew is allowed, sixty-one is not.
        assert_eq!(c(true, true, true, 1000, 1060, 1200), ASSERTION_ACCEPT);
        assert_eq!(
            c(true, true, true, 1000, 1061, 1200),
            ASSERTION_NOT_YET_VALID
        );
        // An assertion that expires now is expired.
        assert_eq!(c(true, true, true, 1200, 1000, 1200), ASSERTION_EXPIRED);
        assert_eq!(c(true, true, true, 1000, 1000, 1301), ASSERTION_TOO_LONG);
        assert_eq!(c(true, true, true, 1000, 1000, 1300), ASSERTION_ACCEPT);
        assert_eq!(c(true, true, true, 1000, 1050, 1040), ASSERTION_TOO_LONG);
    }

    #[test]
    fn grant_narrowing_takes_the_smaller_limits() {
        assert_eq!(grant_narrow_limits(100, 5, 50, 9), (50, 5));
        assert_eq!(grant_narrow_limits(100, 5, 500, 2), (100, 2));
        assert_eq!(grant_narrow_limits(100, 5, 100, 5), (100, 5));
    }

    #[test]
    fn an_action_gets_only_the_proxy_and_metadata() {
        assert_eq!(function_grants(false, 0xff), FN_CAP_PROXY | FN_CAP_METADATA);
        assert_eq!(function_grants(true, 0xff), FN_SYNC_CAPS);
        assert_eq!(function_grants(true, FN_CAP_PROXY), FN_CAP_PROXY);
        assert!(!function_may(FN_SYNC_CAPS, 0), "no capability is no call");
    }

    proptest! {
        #[test]
        fn a_function_never_gets_more_than_it_declares_or_its_kind_allows(
            is_sync: bool, declared: u8, cap in 0u8..16,
        ) {
            let grants = function_grants(is_sync, declared);
            let kind = if is_sync { FN_SYNC_CAPS } else { FN_ACTION_CAPS };
            prop_assert_eq!(grants & !(declared & kind), 0);
            if function_may(grants, cap) {
                prop_assert!(cap != 0 && declared & cap == cap && kind & cap == cap);
            }
            if !is_sync {
                prop_assert!(!function_may(grants, FN_CAP_RECORDS));
                prop_assert!(!function_may(grants, FN_CAP_CHECKPOINT));
            }
        }

        #[test]
        fn grant_allows_only_when_every_condition_holds(
            revoked: bool, now: u64, exp: u64, uses: u64, max: u64,
            same: bool, has: bool, w: bool, nw: bool,
        ) {
            let allowed = grant_check(revoked, now, exp, uses, max, same, has, w, nw) == GRANT_ALLOW;
            let expected = !revoked && now < exp && same && has && (w || !nw) && uses < max;
            prop_assert_eq!(allowed, expected);
        }

        #[test]
        fn an_assertion_is_accepted_only_when_each_condition_holds(
            t: bool, a: bool, c: bool, now: u64, iat: u64, exp: u64, life: u64, skew: u64,
        ) {
            let ok = assertion_check(t, a, c, now, iat, exp, life, skew) == ASSERTION_ACCEPT;
            let (now_i, iat_i, exp_i) = (i128::from(now), i128::from(iat), i128::from(exp));
            let expected = t && a && c
                && iat_i <= now_i + i128::from(skew)
                && now_i < exp_i
                && iat_i <= exp_i
                && exp_i - iat_i <= i128::from(life);
            prop_assert_eq!(ok, expected);
            // A purged jti cannot come back: no accept at or after expiry.
            if ok {
                prop_assert!(exp_i <= now_i + i128::from(skew) + i128::from(life));
            }
        }

        #[test]
        fn a_joined_pattern_matches_each_path_of_both(
            pairs in prop::collection::vec((0u128..5, 0u128..5), 0..5),
            path in prop::collection::vec(2u128..5, 0..6),
        ) {
            let a: Vec<u128> = pairs.iter().map(|(a, _)| *a).collect();
            let b: Vec<u128> = pairs.iter().map(|(_, b)| *b).collect();
            let join: Vec<u128> = pairs.iter().map(|(a, b)| path_seg_join(*a, *b)).collect();
            prop_assert!(path_glob_covers(&join, &a) && path_glob_covers(&join, &b));
            if path_glob_matches(&a, &path) || path_glob_matches(&b, &path) {
                prop_assert!(path_glob_matches(&join, &path));
            }
        }

        #[test]
        fn a_narrowed_grant_allows_only_what_its_parent_allows(
            now: u64, p_exp: u64, p_w: bool, p_left: u64,
            a_exp: u64, a_w: bool, a_uses: u64, nw: bool, used: u64,
        ) {
            let (c_exp, c_max) = grant_narrow_limits(p_exp, p_left, a_exp, a_uses);
            let c_w = p_w && a_w;
            let child = grant_check(false, now, c_exp, used, c_max, true, true, c_w, nw);
            if child == GRANT_ALLOW {
                prop_assert_eq!(grant_check(false, now, p_exp, used, p_left, true, true, p_w, nw), GRANT_ALLOW);
            }
        }
    }

    #[test]
    fn verus_bodies_match() {
        let spec = include_str!("../../../verus/policy.rs");
        let code = include_str!("policy.rs");
        // `strip_verus` removes the proof code, so `backoff_ms` is in the list.
        for name in [
            "backoff_ms",
            "lease_free",
            "lease_until_ms",
            "token_call_limit_ms",
            "ipv4_internal",
            "ipv4_of_segments",
            "ipv6_internal",
            "token_expired",
            "secs_to_ms",
            "expires_at_ms",
            "wait_until_ms",
            "session_live",
            "refresh_gate",
            "record_failure",
            "sync_frequency_ms",
            "decide",
            "webhook_check",
            "webhook_fresh",
            "scope_grants",
            "grant_check",
            "grant_narrow_limits",
            "assertion_check",
            "ocsf_outcome",
            "purpose_check",
            "grant_narrow_purpose",
            "policy_hook_verdict",
            "read_time_due",
            "pool_check_due",
            "function_grants",
            "function_may",
            "connection_health",
            "failure_days_left",
            "check_verdict",
            "grant_fit",
            "grant_standing",
            "grant_chain_standing",
            "grant_release_reaches",
            "grant_runway_ms",
            "grant_detail_check",
            "grant_narrow_methods",
            "path_glob_matches",
            "path_glob_covers",
            "path_seg_join",
            "tool_check",
            "rate_window_charge",
            "grant_fit_methods",
            "approval_needed",
            "grant_narrow_approval",
            "approval_live",
            "approval_live_since",
            "approval_check",
            "approval_decidable",
            "approval_precedent",
            "exchange_access",
            "txn_token_expiry_ms",
            "txn_token_live",
            "set_check",
            "dpop_proof_check",
            "sender_check",
            "grant_narrow_dpop",
            "integration_loss",
            "delete_impact",
            "agent_access",
            "rehearsal_call",
            "key_state",
            "iss_accepted",
            "oauth_client_choice",
            "atproto_session_check",
            "catalog_change",
            "catalog_blocks",
            "reply_class",
            "fault_scope",
        ] {
            assert_eq!(body(spec, name, true), body(code, name, false), "{name}");
        }
        // The constants that the proofs use must have the same values.
        let spec_consts = constants(spec);
        let code_consts = constants(code);
        assert!(spec_consts.len() >= 5, "{spec_consts:?}");
        for (name, value) in &spec_consts {
            assert_eq!(code_consts.get(name), Some(value), "{name}");
        }
    }

    #[test]
    fn the_drift_check_sees_changes() {
        let code =
            "pub const A: u64 = 1;\npub fn f(x: u64) -> u64 {\n    x /* note */ + 1 // tail\n}\n";
        assert_eq!(body(code, "f", false), "x+1");
        assert_eq!(constants(code).get("A").map(String::as_str), Some("u64=1;"));
        assert_eq!(strip_block_comments("a/*b*/c/*d"), "ac");
        // Proof code goes. Code that is not proof code stays.
        let spec = "pub fn g(x: u64) -> (r: u64)\n    ensures r == x,\n{\n    let mut i = 0;\n    while i < x\n        invariant\n            i <= x,\n        decreases x - i,\n    {\n        proof { lemma(i); }\n        assert(i < x) by (bit_vector);\n        i += 1;\n    }\n    assert(i == x);\n    i\n}\n";
        let code = "pub fn g(x: u64) -> u64 {\n    let mut i = 0;\n    while i < x {\n        i += 1;\n    }\n    i\n}\n";
        assert_eq!(body(spec, "g", true), body(code, "g", false));
        assert_eq!(body(code, "g", false), "letmuti=0;whilei<x{i+=1;}i");
        // A change in the code is still seen.
        let changed = code.replace("i += 1", "i += 2");
        assert_ne!(body(spec, "g", true), body(&changed, "g", false));
    }

    #[test]
    fn an_integration_delete_kills_a_grant_with_no_other_integration() {
        assert_eq!(integration_loss(false, 0), LOSS_NONE);
        assert_eq!(integration_loss(false, 3), LOSS_NONE);
        assert_eq!(integration_loss(true, 2), LOSS_NARROWED);
        assert_eq!(integration_loss(true, 0), LOSS_DEAD);
    }

    #[test]
    fn the_agent_access_keeps_the_widest_live_grant() {
        assert_eq!(agent_access(FIT_DROP, GRANT_REVOKED, true), FIT_DROP);
        assert_eq!(agent_access(FIT_DROP, GRANT_ALLOW, false), FIT_READ);
        assert_eq!(agent_access(FIT_READ, GRANT_ALLOW, true), FIT_WRITE);
        assert_eq!(agent_access(FIT_READ, GRANT_EXPIRED, true), FIT_READ);
        assert_eq!(agent_access(FIT_WRITE, GRANT_ALLOW, false), FIT_WRITE);
    }

    #[test]
    fn a_fault_needs_most_of_two_or_more_connections_to_be_wide() {
        for (seen, hit, want) in [
            (0, 0, FAULT_NONE),
            (9, 0, FAULT_NONE),
            (1, 1, FAULT_UNSURE),
            (2, 1, FAULT_SOME),
            (2, 2, FAULT_MOST),
            (3, 1, FAULT_SOME),
            (3, 2, FAULT_MOST),
            (10, 5, FAULT_SOME),
            (10, 6, FAULT_MOST),
            (u64::MAX, u64::MAX, FAULT_MOST),
            (u64::MAX, 1, FAULT_SOME),
        ] {
            assert_eq!(fault_scope(seen, hit), want, "{hit} of {seen}");
        }
    }

    #[test]
    fn a_reply_class_names_who_refused() {
        for (status, want) in [
            (200, REPLY_ANSWERED),
            (302, REPLY_ANSWERED),
            (400, REPLY_ANSWERED),
            (401, REPLY_UNAUTHORIZED),
            (403, REPLY_ANSWERED),
            (404, REPLY_ANSWERED),
            (429, REPLY_RATE_LIMITED),
            (499, REPLY_ANSWERED),
            (500, REPLY_SERVER_ERROR),
            (503, REPLY_SERVER_ERROR),
        ] {
            assert_eq!(reply_class(status), want, "{status}");
        }
    }

    #[test]
    fn a_rehearsal_sends_reads_up_to_its_limit() {
        assert_eq!(rehearsal_call(false, 0, 1), REHEARSE_SEND);
        assert_eq!(rehearsal_call(false, 1, 1), REHEARSE_LIMIT);
        assert_eq!(rehearsal_call(true, 0, 1), REHEARSE_WRITE);
        assert_eq!(rehearsal_call(true, 1, 1), REHEARSE_WRITE);
        assert_eq!(rehearsal_call(false, 0, 0), REHEARSE_LIMIT);
    }

    #[test]
    fn a_losing_grant_makes_the_delete_break() {
        assert_eq!(delete_impact(0, 0), IMPACT_NONE);
        assert_eq!(delete_impact(4, 0), IMPACT_ENDS);
        assert_eq!(delete_impact(0, 1), IMPACT_BREAKS);
        assert_eq!(delete_impact(9, 2), IMPACT_BREAKS);
    }

    proptest! {
        #[test]
        fn the_delete_verdict_is_none_only_with_nothing_in_use(c: u64, g: u64, c2: u64, g2: u64) {
            let v = delete_impact(c, g);
            prop_assert_eq!(v == IMPACT_NONE, c == 0 && g == 0);
            prop_assert_eq!(v == IMPACT_BREAKS, g > 0);
            if c <= c2 && g <= g2 {
                prop_assert!(v <= delete_impact(c2, g2));
            }
        }
    }

    #[test]
    fn a_txn_token_lives_its_ttl_within_the_chain() {
        let now = 1_000_000;
        assert_eq!(txn_token_expiry_ms(now, 60_000, u64::MAX), now + 60_000);
        assert_eq!(txn_token_expiry_ms(now, 60_000, now + 5_000), now + 5_000);
        assert_eq!(
            txn_token_expiry_ms(now, u64::MAX, u64::MAX),
            now + MAX_TXN_TOKEN_TTL_MS
        );
        assert_eq!(
            txn_token_expiry_ms(u64::MAX - 1, 60_000, u64::MAX),
            u64::MAX
        );
        assert_eq!(txn_token_expiry_ms(now, 60_000, now), now, "an ended chain");
    }

    #[test]
    fn a_txn_token_ends_at_the_start_of_the_second_of_its_expiry() {
        assert!(txn_token_live(1_999, 2_000));
        assert!(!txn_token_live(2_000, 2_000));
        assert!(txn_token_live(1_999, 2_999));
        assert!(!txn_token_live(2_000, 2_999), "exp is 2 s");
        assert!(!txn_token_live(3_000, 2_000));
        assert!(!txn_token_live(0, 999));
    }

    proptest! {
        #[test]
        fn a_new_txn_token_is_live_until_the_last_part_second_of_its_chain(
            now in 0..u64::MAX - MAX_TXN_TOKEN_TTL_MS,
            ttl in 1_000_u64..,
            left in 0_u64..5_000,
        ) {
            let chain = now.saturating_add(left);
            let exp = txn_token_expiry_ms(now, ttl, chain);
            prop_assert_eq!(txn_token_live(now, exp), now < chain / 1000 * 1000);
        }

        #[test]
        fn a_txn_token_never_outlives_its_chain(now: u64, ttl: u64, chain: u64) {
            let exp = txn_token_expiry_ms(now, ttl, chain);
            prop_assert!(exp <= chain);
            prop_assert!(u128::from(exp) <= u128::from(now) + u128::from(MAX_TXN_TOKEN_TTL_MS));
            if now < chain && ttl > 0 {
                prop_assert!(exp > now);
            }
        }
    }

    #[test]
    fn a_check_rejects_only_when_each_reply_is_401() {
        let all = |replies: &[u16]| {
            replies
                .iter()
                .fold(CHECK_UNSUPPORTED, |v, s| check_verdict(v, *s))
        };
        assert_eq!(all(&[]), CHECK_UNSUPPORTED);
        assert_eq!(all(&[401, 401]), CHECK_REJECTED);
        assert_eq!(all(&[403, 401]), CHECK_FORBIDDEN);
        for unclear in [0, 199, 300, 400, 429, 500] {
            assert_eq!(all(&[401, unclear, 403]), CHECK_UNKNOWN, "{unclear}");
        }
        for good in [200, 299] {
            assert_eq!(all(&[good, 401, 0]), CHECK_ACCEPTED, "{good}");
        }
    }

    #[test]
    fn the_worst_health_fact_wins() {
        for (exhausted, attempts, expired, refreshable, idle, want) in [
            (false, 0, false, true, false, HEALTH_OK),
            (false, 0, false, false, false, HEALTH_OK),
            (false, 0, false, true, true, HEALTH_IDLE),
            (false, 0, true, true, true, HEALTH_EXPIRED),
            (false, 1, true, true, true, HEALTH_FAILING),
            (false, 1, false, false, true, HEALTH_FAILING),
            (false, 0, true, false, true, HEALTH_LAPSED),
            (false, 1, true, false, true, HEALTH_LAPSED),
            (true, 0, false, true, false, HEALTH_EXHAUSTED),
            (true, 4, true, false, true, HEALTH_EXHAUSTED),
        ] {
            assert_eq!(
                connection_health(exhausted, attempts, expired, refreshable, idle),
                want,
                "{exhausted} {attempts} {expired} {refreshable} {idle}"
            );
        }
    }

    #[test]
    fn failure_days_left_counts_down_to_zero() {
        let max = MAX_FAILED_REFRESH_DAYS;
        assert_eq!(failure_days_left(0, max), 4);
        assert_eq!(failure_days_left(3, max), 1);
        assert_eq!(failure_days_left(4, max), 0);
        assert_eq!(failure_days_left(u32::MAX, max), 0);
        assert_eq!(failure_days_left(0, 0), 0);
    }

    #[test]
    fn rate_window_charge_cases() {
        let w = 60_000;
        let t = 10 * w;
        assert_eq!(rate_window_charge(t, false, 0, 0, 2, w), (true, t, 1));
        assert_eq!(rate_window_charge(t + w - 1, true, t, 1, 2, w).2, 2);
        assert_eq!(rate_window_charge(t + w, true, t, 2, 2, w).1, t + w);
        // A call that was overtaken counts in the running window.
        assert_eq!(rate_window_charge(t - 1, true, t, 1, 2, w), (true, t, 2));
        assert_eq!(rate_window_charge(t - 1, true, t, 2, 2, w), (false, t, 2));
        assert_eq!(rate_window_charge(t - w, true, t, 2, 2, w), (false, t, 2));
        // The clock went back by more than a window: a new window.
        let back = t - w - 1;
        assert_eq!(rate_window_charge(back, true, t, 2, 2, w), (true, back, 1));
        // A window shorter than the slack keeps the slack.
        let s = RATE_CLOCK_SLACK_MS;
        assert!(!rate_window_charge(t - s, true, t, 1, 1, 1_000).0);
        assert!(rate_window_charge(t - s - 1, true, t, 1, 1, 1_000).0);
        assert!(rate_window_charge(0, true, u64::MAX, 1, 1, 1_000).0);
        assert!(!rate_window_charge(t, false, 0, 0, 0, w).0);
    }

    proptest! {
        #[test]
        fn a_burst_in_any_order_never_passes_the_rate(
            offsets in proptest::collection::vec(0u64..1_000, 1..40), calls in 1u64..10,
        ) {
            // All times are in one window length, so one window holds them.
            let (mut row, mut sent) = (None, 0u64);
            for o in offsets {
                let (start, uses) = row.unwrap_or((0, 0));
                let (ok, start, uses) =
                    rate_window_charge(5_000 + o, row.is_some(), start, uses, calls, 1_000);
                if ok {
                    row = Some((start, uses));
                    sent += 1;
                }
            }
            prop_assert!(sent <= calls, "{sent} calls, limit {calls}");
        }
    }

    #[test]
    fn read_time_due_cases() {
        let i = READ_TIME_INTERVAL_MS;
        assert!(read_time_due(5, false, 0, i), "no stored time");
        assert!(read_time_due(0, false, 0, i), "no stored time at zero");
        assert!(!read_time_due(1_000, true, 1_000, i), "same instant");
        assert!(!read_time_due(1_000 + i - 1, true, 1_000, i), "last ms");
        assert!(read_time_due(1_000 + i, true, 1_000, i), "at the interval");
        assert!(read_time_due(999, true, 1_000, i), "clock went back");
        assert!(read_time_due(u64::MAX, true, 0, i), "no overflow");
        assert!(read_time_due(7, true, 7, 0), "no interval: each read");
    }

    #[test]
    fn pool_check_due_cases() {
        let l = POOL_CHECK_IDLE_MS;
        assert_eq!(l, 30_000);
        assert!(!pool_check_due(0, l), "just used");
        assert!(!pool_check_due(l - 1, l), "last ms before the limit");
        assert!(pool_check_due(l, l), "at the limit");
        assert!(pool_check_due(u64::MAX, l), "very old");
        assert!(pool_check_due(0, 0), "no limit: each checkout");
    }

    proptest! {
        #[test]
        fn no_days_left_exactly_when_exhausted(attempts in any::<u32>(), max in 0_u32..100) {
            prop_assert_eq!(failure_days_left(attempts, max) == 0, attempts >= max);
        }

        #[test]
        fn a_healthy_connection_has_no_bad_fact(
            exhausted in any::<bool>(),
            attempts in 0_u32..10,
            expired in any::<bool>(),
            refreshable in any::<bool>(),
            idle in any::<bool>(),
        ) {
            let s = connection_health(exhausted, attempts, expired, refreshable, idle);
            prop_assert!(s <= HEALTH_EXHAUSTED);
            prop_assert_eq!(s == HEALTH_OK, !exhausted && attempts == 0 && !expired && !idle);
            prop_assert_eq!(s == HEALTH_EXHAUSTED, exhausted);
            prop_assert_eq!(s == HEALTH_LAPSED, !exhausted && expired && !refreshable);
            prop_assert!(s != HEALTH_EXPIRED || refreshable);
        }

        #[test]
        fn a_skipped_check_means_a_recent_use(idle in any::<u64>(), more in any::<u64>(), l in any::<u64>()) {
            let due = pool_check_due(idle, l);
            prop_assert_eq!(!due, idle < l);
            if due {
                prop_assert!(pool_check_due(idle.saturating_add(more), l));
            }
            prop_assert!(pool_check_due(idle, 0));
        }

        #[test]
        fn read_time_lag_is_bounded(now in any::<u64>(), has in any::<bool>(), last in any::<u64>(), i in 0_u64..10_000_000) {
            let due = read_time_due(now, has, last, i);
            if !due {
                prop_assert!(has && last <= now && now - last < i);
            }
            if !has || i == 0 {
                prop_assert!(due);
            }
        }
    }

    #[test]
    fn constants_match_the_plan() {
        // docs/plan.md AC9, AC11 and AC15 give these values.
        assert_eq!(DEFAULT_REFRESH_BUFFER_MS, 15 * 60 * 1000);
        assert_eq!(REFRESH_COOLDOWN_MS, 30 * 1000);
        assert_eq!(MAX_FAILED_REFRESH_DAYS, 4);
        assert_eq!(MAX_ATTEMPTS, 10);
        assert_eq!(MIN_SYNC_FREQUENCY_MS, 30 * 1000);
        assert_eq!(MS_PER_DAY, 24 * 60 * 60 * 1000);
    }

    #[test]
    fn expiry_at_a_real_time() {
        // 2023-11-14T22:13:20Z in ms. Tests with small times miss overflow
        // and operator mistakes.
        let now = 1_700_000_000_000_u64;
        assert_eq!(expires_at_ms(now, 4 * 3_600, false), now + 14_400_000);
        assert_eq!(expires_at_ms(now, 30 * 86_400, false), now + 2_592_000_000);
        assert_eq!(expires_at_ms(now, 14_400_000, true), now + 14_400_000);
        assert!(!token_expired(
            now,
            now + 14_400_000,
            DEFAULT_REFRESH_BUFFER_MS
        ));
        assert!(token_expired(now, now + 600_000, DEFAULT_REFRESH_BUFFER_MS));
    }

    #[test]
    fn expiry_edges() {
        assert!(token_expired(1_000, 1_000, 0));
        assert!(token_expired(1_000, 999, 0));
        assert!(!token_expired(1_000, 1_001, 0));
        assert!(token_expired(1_000, 1_500, 501));
        assert!(!token_expired(1_000, 1_500, 500));
        assert!(token_expired(u64::MAX, 0, 0));
        assert!(!token_expired(0, u64::MAX, u64::MAX - 1));
        assert!(!token_expired(0, u64::MAX, u64::MAX));
        assert!(token_expired(1, u64::MAX, u64::MAX));
    }

    #[test]
    fn seconds_and_expiry_saturate() {
        assert_eq!(secs_to_ms(0), 0);
        assert_eq!(secs_to_ms(3_600), 3_600_000);
        assert_eq!(secs_to_ms(u64::MAX / 1000), (u64::MAX / 1000) * 1000);
        assert_eq!(secs_to_ms(u64::MAX / 1000 + 1), u64::MAX);
        assert_eq!(expires_at_ms(1_000, 60, false), 61_000);
        assert_eq!(expires_at_ms(1_000, 60, true), 1_060);
        assert_eq!(expires_at_ms(u64::MAX - 5, 60, true), u64::MAX);
        assert_eq!(expires_at_ms(5, u64::MAX, false), u64::MAX);
    }

    #[test]
    fn wait_and_session_edges() {
        assert_eq!(wait_until_ms(1_000, 4_000), 3_000);
        assert_eq!(wait_until_ms(4_000, 1_000), 0);
        assert_eq!(wait_until_ms(4_000, 4_000), 0);
        assert!(session_live(999, 1_000));
        assert!(!session_live(1_000, 1_000));
    }

    #[test]
    fn gate_rules() {
        let c = REFRESH_COOLDOWN_MS;
        assert_eq!(refresh_gate(true, true, Some(10), 10, c), Gate::Proceed);
        assert_eq!(refresh_gate(false, true, None, 10, c), Gate::Exhausted);
        assert_eq!(refresh_gate(false, false, None, 10, c), Gate::Proceed);
        assert_eq!(
            refresh_gate(false, false, Some(0), c - 1, c),
            Gate::Cooldown
        );
        assert_eq!(refresh_gate(false, false, Some(0), c, c), Gate::Proceed);
        // A failure time in the future (clock skew) is inside the cooldown.
        assert_eq!(refresh_gate(false, false, Some(50), 10, c), Gate::Cooldown);
    }

    #[test]
    fn failure_counts_once_per_day() {
        assert_eq!(record_failure(0, None, 5, 4), (1, false));
        assert_eq!(record_failure(1, Some(5), 5, 4), (1, false));
        assert_eq!(record_failure(1, Some(5), 6, 4), (2, false));
        assert_eq!(record_failure(3, Some(6), 7, 4), (4, true));
        assert_eq!(record_failure(4, Some(7), 7, 4), (4, true));
        assert_eq!(record_failure(u32::MAX, Some(1), 2, 4), (u32::MAX, true));
    }

    #[test]
    fn sync_frequency_has_a_floor() {
        assert_eq!(sync_frequency_ms(0), MIN_SYNC_FREQUENCY_MS);
        assert_eq!(sync_frequency_ms(29_999), MIN_SYNC_FREQUENCY_MS);
        assert_eq!(sync_frequency_ms(60_000), 60_000);
    }

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff_ms(100, 0, 1_000), 100);
        assert_eq!(backoff_ms(100, 1, 1_000), 100);
        assert_eq!(backoff_ms(100, 2, 1_000), 200);
        assert_eq!(backoff_ms(100, 4, 1_000), 800);
        assert_eq!(backoff_ms(100, 5, 1_000), 1_000);
        assert_eq!(backoff_ms(5_000, 1, 1_000), 1_000);
        assert_eq!(backoff_ms(0, 9, 1_000), 0);
        assert_eq!(backoff_ms(u64::MAX, 60, u64::MAX), u64::MAX);
        assert_eq!(backoff_ms(3, u32::MAX, u64::MAX), u64::MAX);
    }

    #[test]
    fn lease_rules() {
        // No row, the own row, or an ended row: the lease is free.
        assert!(lease_free(false, false, u64::MAX, 0));
        assert!(lease_free(true, true, u64::MAX, 0));
        assert!(lease_free(true, false, 1_000, 1_000));
        assert!(lease_free(true, false, 1_000, 1_001));
        // Another owner holds a lease that has not ended.
        assert!(!lease_free(true, false, 1_000, 999));
        assert_eq!(lease_until_ms(1_000, 120_000), 121_000);
        assert_eq!(lease_until_ms(u64::MAX - 5, 120_000), u64::MAX);
        assert_eq!(lease_until_ms(7, 0), 7);
    }

    #[test]
    fn token_call_limit_is_three_quarters() {
        assert_eq!(token_call_limit_ms(120_000), 90_000);
        assert_eq!(token_call_limit_ms(4), 3);
        // Rounded up: 3/4 of 5 is 3.75.
        assert_eq!(token_call_limit_ms(5), 4);
        assert_eq!(token_call_limit_ms(1), 1);
        assert_eq!(token_call_limit_ms(0), 0);
        assert_eq!(token_call_limit_ms(u64::MAX), u64::MAX - u64::MAX / 4);
    }

    /// The rule before the verified classifier, with the `std` helpers. The
    /// proptests compare the two.
    fn std_internal4(v4: std::net::Ipv4Addr) -> bool {
        let [a, b, ..] = v4.octets();
        v4.is_private()
            || v4.is_loopback()
            || v4.is_link_local()
            || v4.is_multicast()
            || a == 0
            || a >= 240
            || (a == 100 && (64..128).contains(&b))
            || (a == 198 && (b == 18 || b == 19))
    }

    fn std_internal6(v6: std::net::Ipv6Addr) -> bool {
        let s = v6.segments();
        let embedded = |hi: u16, lo: u16| {
            let [h1, h2] = hi.to_be_bytes();
            let [l1, l2] = lo.to_be_bytes();
            std_internal4(std::net::Ipv4Addr::new(h1, h2, l1, l2))
        };
        if let Some(mapped) = v6.to_ipv4_mapped() {
            return std_internal4(mapped);
        }
        if v6.is_loopback() || v6.is_unspecified() {
            return true;
        }
        match s {
            [0, 0, 0, 0, 0, 0, hi, lo]
            | [0x64, 0xff9b, 0, 0, 0, 0, hi, lo]
            | [0x2002, hi, lo, ..] => embedded(hi, lo),
            [0x64, 0xff9b, 1, ..] => true,
            [first, ..] => {
                (first & 0xfe00) == 0xfc00
                    || (first & 0xffc0) == 0xfe80
                    || (first & 0xffc0) == 0xfec0
                    || (first & 0xff00) == 0xff00
            }
        }
    }

    #[test]
    fn ip_classes() {
        let v4 = |a: u8, b: u8, c: u8, d: u8| ipv4_internal(u32::from_be_bytes([a, b, c, d]));
        for (ip, internal) in [
            ((0, 1, 2, 3), true),
            ((10, 0, 0, 5), true),
            ((100, 64, 0, 1), true),
            ((100, 127, 255, 254), true),
            ((100, 63, 255, 255), false),
            ((100, 128, 0, 1), false),
            ((127, 0, 0, 1), true),
            ((169, 254, 169, 254), true),
            ((172, 16, 0, 1), true),
            ((172, 31, 255, 255), true),
            ((172, 15, 255, 255), false),
            ((172, 32, 0, 0), false),
            ((192, 168, 1, 1), true),
            ((198, 18, 0, 1), true),
            ((198, 19, 255, 1), true),
            ((198, 17, 255, 255), false),
            ((198, 20, 0, 1), false),
            ((224, 0, 0, 1), true),
            ((240, 0, 0, 1), true),
            ((255, 255, 255, 255), true),
            ((223, 255, 255, 255), false),
            ((8, 8, 8, 8), false),
            ((1, 0, 0, 1), false),
        ] {
            assert_eq!(v4(ip.0, ip.1, ip.2, ip.3), internal, "{ip:?}");
        }
        assert_eq!(ipv4_of_segments(0x7f00, 0x0001), 0x7f00_0001);
        let v6 = |text: &str| ipv6_internal(text.parse::<std::net::Ipv6Addr>().unwrap().segments());
        for (ip, internal) in [
            ("::", true),
            ("::1", true),
            ("::7f00:1", true),
            ("::808:808", false),
            ("::ffff:127.0.0.1", true),
            ("::ffff:8.8.8.8", false),
            ("64:ff9b::a00:1", true),
            ("64:ff9b::808:808", false),
            ("64:ff9b:1::1", true),
            ("2002:7f00:1::", true),
            ("2002:808:808::", false),
            ("fc00::1", true),
            ("fdff::1", true),
            ("fe80::1", true),
            ("fec0::1", true),
            ("ff02::1", true),
            ("2001:4860:4860::8888", false),
            ("fe00::1", false),
        ] {
            assert_eq!(v6(ip), internal, "{ip}");
        }
    }

    const RULE: RetryRule = RetryRule {
        max_attempts: 3,
        initial_backoff_ms: 100,
        max_wait_ms: 1_000,
    };

    #[test]
    fn decide_examples() {
        use Outcome::{ClientError, NetworkError, RateLimited, ServerError, Success};
        assert_eq!(decide(Success, 1, true, true, None, &RULE), Step::Done);
        assert_eq!(
            decide(RateLimited, 1, false, false, None, &RULE),
            Step::Retry(100)
        );
        assert_eq!(
            decide(RateLimited, 1, false, false, Some(700), &RULE),
            Step::Retry(700)
        );
        assert_eq!(
            decide(RateLimited, 1, false, false, Some(1_001), &RULE),
            Step::GiveUp
        );
        assert_eq!(
            decide(RateLimited, 3, true, false, None, &RULE),
            Step::GiveUp
        );
        assert_eq!(
            decide(ServerError, 2, true, false, None, &RULE),
            Step::Retry(200)
        );
        assert_eq!(
            decide(ServerError, 1, false, false, None, &RULE),
            Step::Done
        );
        assert_eq!(
            decide(ServerError, 1, false, true, None, &RULE),
            Step::Retry(100)
        );
        assert_eq!(
            decide(NetworkError, 1, true, false, None, &RULE),
            Step::Retry(100)
        );
        assert_eq!(
            decide(NetworkError, 1, false, false, None, &RULE),
            Step::Done
        );
        assert_eq!(decide(ClientError, 1, true, false, None, &RULE), Step::Done);
        assert_eq!(
            decide(ClientError, 1, false, true, Some(5), &RULE),
            Step::Retry(5)
        );
        let big = RetryRule {
            max_attempts: u32::MAX,
            ..RULE
        };
        assert_eq!(
            decide(RateLimited, MAX_ATTEMPTS, true, true, None, &big),
            Step::GiveUp
        );
        assert_eq!(
            decide(RateLimited, MAX_ATTEMPTS - 1, true, true, None, &big),
            Step::Retry(1_000)
        );
    }

    fn any_outcome() -> impl Strategy<Value = Outcome> {
        prop_oneof![
            Just(Outcome::Success),
            Just(Outcome::RateLimited),
            Just(Outcome::ServerError),
            Just(Outcome::NetworkError),
            Just(Outcome::ClientError),
        ]
    }

    /// Closed form of the backoff, with 128-bit math.
    fn closed_form(initial: u64, attempt: u32, cap: u64) -> u64 {
        let exp = attempt.max(1) - 1;
        if exp >= 64 {
            return if initial == 0 { 0 } else { cap };
        }
        let raw = u128::from(initial) << exp;
        u64::try_from(raw.min(u128::from(cap))).unwrap_or(cap)
    }

    proptest! {
        #[test]
        fn backoff_matches_closed_form(initial in 0_u64..1_000_000, attempt in 0_u32..80, cap in 0_u64..10_000_000) {
            prop_assert_eq!(backoff_ms(initial, attempt, cap), closed_form(initial, attempt, cap));
        }

        #[test]
        fn decide_invariants(
            outcome in any_outcome(),
            attempt in 1_u32..20,
            idempotent: bool,
            opted_in: bool,
            header in proptest::option::of(0_u64..5_000),
            max_attempts in 0_u32..20,
        ) {
            let rule = RetryRule { max_attempts, initial_backoff_ms: 50, max_wait_ms: 2_000 };
            let step = decide(outcome, attempt, idempotent, opted_in, header, &rule);
            let retryable = match outcome {
                Outcome::Success => false,
                Outcome::RateLimited => true,
                Outcome::ServerError | Outcome::NetworkError => idempotent || opted_in,
                Outcome::ClientError => opted_in,
            };
            if let Step::Retry(wait) = step {
                prop_assert!(retryable);
                prop_assert!(attempt < max_attempts.min(MAX_ATTEMPTS));
                prop_assert!(wait <= rule.max_wait_ms);
                if let Some(h) = header {
                    prop_assert_eq!(wait, h);
                }
            }
            prop_assert_eq!(step == Step::Done, !retryable);
        }

        #[test]
        fn ipv4_class_matches_the_std_rule(x: u32) {
            prop_assert_eq!(ipv4_internal(x), std_internal4(std::net::Ipv4Addr::from(x)));
        }

        #[test]
        fn ipv6_class_matches_the_std_rule(
            first in prop_oneof![Just(0_u16), Just(0x64), Just(0x2002), Just(0xfc00), Just(0xfe80), Just(0xfec0), Just(0xff00), any::<u16>()],
            second in prop_oneof![Just(0_u16), Just(0xff9b), any::<u16>()],
            third in prop_oneof![Just(0_u16), Just(1), any::<u16>()],
            mid in prop_oneof![Just([0_u16; 2]), any::<[u16; 2]>()],
            sixth in prop_oneof![Just(0_u16), Just(0xffff), any::<u16>()],
            tail: [u16; 2],
        ) {
            let s = [first, second, third, mid[0], mid[1], sixth, tail[0], tail[1]];
            prop_assert_eq!(ipv6_internal(s), std_internal6(std::net::Ipv6Addr::from(s)));
        }

        #[test]
        fn a_lease_of_another_owner_blocks_until_it_ends(until: u64, now: u64) {
            prop_assert_eq!(lease_free(true, false, until, now), until <= now);
        }

        #[test]
        fn token_call_ends_inside_the_lease(ttl in 4_u64.., now in 0_u64..u64::MAX / 2) {
            let limit = token_call_limit_ms(ttl);
            prop_assert!(limit < ttl);
            prop_assert!(u128::from(limit) * 4 >= u128::from(ttl) * 3);
            prop_assert!(now.saturating_add(limit) <= lease_until_ms(now, ttl));
        }

        #[test]
        fn a_set_accept_needs_every_condition(
            trusted: bool, aud: bool, wf: bool,
            now in 0_u64..u64::MAX / 2, iat in 0_u64..u64::MAX / 2,
            max_age in 0_u64..10_000_000, skew in 0_u64..100_000,
        ) {
            let accepted = set_check(trusted, aud, wf, now, iat, max_age, skew) == SET_ACCEPT;
            let spec = trusted && aud && wf
                && u128::from(iat) <= u128::from(now) + u128::from(skew)
                && u128::from(now) < u128::from(iat) + u128::from(max_age);
            prop_assert_eq!(accepted, spec);
        }

        #[test]
        fn a_too_old_set_stays_too_old(iat in 0_u64..1_000_000, max_age in 0_u64..1_000_000, later in 0_u64..1_000_000) {
            let t = iat + max_age + later;
            prop_assert_eq!(set_check(true, true, true, t, iat, max_age, 60_000), SET_TOO_OLD);
        }

        #[test]
        fn expired_is_monotonic_in_time(now in 0_u64..1_000_000, later in 0_u64..1_000_000, exp in 0_u64..2_000_000, buf in 0_u64..100_000) {
            if token_expired(now, exp, buf) {
                prop_assert!(token_expired(now.saturating_add(later), exp, buf));
            }
        }
    }

    #[test]
    fn dpop_proof_check_cases() {
        let (age, skew) = (DPOP_MAX_AGE_MS, DPOP_SKEW_MS);
        let now = 1_000_000;
        assert_eq!(
            dpop_proof_check(true, true, true, now, now, age, skew),
            DPOP_ACCEPT
        );
        assert_eq!(
            dpop_proof_check(false, true, true, now, now, age, skew),
            DPOP_NOT_SIGNED
        );
        assert_eq!(
            dpop_proof_check(true, false, true, now, now, age, skew),
            DPOP_WRONG_REQUEST
        );
        assert_eq!(
            dpop_proof_check(true, true, false, now, now, age, skew),
            DPOP_WRONG_TOKEN
        );
        assert_eq!(
            dpop_proof_check(true, true, true, now, now + skew, age, skew),
            DPOP_ACCEPT
        );
        assert_eq!(
            dpop_proof_check(true, true, true, now, now + skew + 1, age, skew),
            DPOP_NOT_YET_VALID
        );
        assert_eq!(
            dpop_proof_check(true, true, true, now, now - age + 1, age, skew),
            DPOP_ACCEPT
        );
        assert_eq!(
            dpop_proof_check(true, true, true, now, now - age, age, skew),
            DPOP_TOO_OLD
        );
        assert_eq!(
            dpop_proof_check(true, true, true, u64::MAX, 0, age, skew),
            DPOP_TOO_OLD
        );
    }

    #[test]
    fn sender_check_cases() {
        assert_eq!(
            sender_check(false, false, false, false, false),
            SENDER_ALLOW
        );
        assert_eq!(
            sender_check(false, false, true, true, false),
            SENDER_NOT_BOUND
        );
        assert_eq!(
            sender_check(true, true, false, false, false),
            SENDER_NEEDS_DPOP
        );
        assert_eq!(
            sender_check(true, true, false, true, true),
            SENDER_NEEDS_DPOP
        );
        assert_eq!(
            sender_check(true, true, true, false, true),
            SENDER_BAD_PROOF
        );
        assert_eq!(sender_check(true, false, true, true, false), SENDER_BIND);
        assert_eq!(
            sender_check(true, true, true, true, false),
            SENDER_WRONG_KEY
        );
        assert_eq!(sender_check(true, true, true, true, true), SENDER_ALLOW);
        assert!(grant_narrow_dpop(true, false));
        assert!(grant_narrow_dpop(false, true));
        assert!(!grant_narrow_dpop(false, false));
    }

    #[test]
    fn key_state_cases() {
        assert_eq!(key_state(true, true, true, 0), KEY_ACTIVE);
        assert_eq!(key_state(true, true, false, 9), KEY_ACTIVE);
        assert_eq!(key_state(true, false, false, 1), KEY_IN_USE);
        assert_eq!(key_state(true, false, true, 1), KEY_IN_USE);
        assert_eq!(key_state(true, false, true, 0), KEY_LOOKUP);
        assert_eq!(key_state(true, false, false, 0), KEY_UNUSED);
        assert_eq!(key_state(false, false, false, 1), KEY_MISSING);
    }

    proptest! {
        #[test]
        fn only_a_key_that_nothing_needs_is_unused(
            ring: bool, active: bool, lookup: bool, sealed: u64
        ) {
            prop_assert_eq!(
                key_state(ring, active, lookup, sealed) == KEY_UNUSED,
                ring && !active && !lookup && sealed == 0
            );
        }
    }

    proptest! {
        #[test]
        fn an_accepted_proof_is_younger_than_the_kept_time(
            now in any::<u64>(), iat in any::<u64>(), age in 1_u64..1_000_000, skew in 0_u64..1_000_000
        ) {
            if dpop_proof_check(true, true, true, now, iat, age, skew) == DPOP_ACCEPT {
                prop_assert!(u128::from(now) < u128::from(iat) + u128::from(age));
                prop_assert!(u128::from(iat) <= u128::from(now) + u128::from(skew));
            }
        }

        #[test]
        fn a_dpop_grant_never_takes_a_bearer_request(
            bound: bool, proof: bool, key: bool
        ) {
            let v = sender_check(true, bound, false, proof, key);
            prop_assert_eq!(v, SENDER_NEEDS_DPOP);
        }

        #[test]
        fn each_pass_of_a_dpop_grant_needs_its_key(
            required: bool, bound: bool, scheme: bool, proof: bool, key: bool
        ) {
            let v = sender_check(required, bound, scheme, proof, key);
            if required && v == SENDER_ALLOW {
                prop_assert!(scheme && proof && bound && key);
            }
            if v == SENDER_BIND {
                prop_assert!(required && scheme && proof && !bound);
            }
            if !required {
                prop_assert_eq!(v == SENDER_ALLOW, !scheme);
            }
        }
    }
}
