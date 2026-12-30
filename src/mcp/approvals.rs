// SPDX-FileCopyrightText: 2026 Vericto S.A.S.
// SPDX-License-Identifier: AGPL-3.0-only

//! The control-plane side of a statement approval (design "MCP execution
//! modes" §9.6, and `agent-statement-approvals.md` §4 in `vericto-fmw`).
//!
//! ## One round trip, and no push channel
//!
//! An approval is not pushed to this process. The retried statement asks for it
//! in the same call that spends it:
//!
//! ```text
//! POST /api/v1/approvals/grants/consume   → consumed | pending | denied
//!                                           | expired | stale | spent | none
//! ```
//!
//! The control plane answers from one atomic `UPDATE … WHERE status =
//! 'approved' AND uses_left > 0 RETURNING`, so two processes retrying the same
//! statement cannot both be told to run it. That is why there is no local grant
//! cache here that could answer "yes" on its own: a cache may only ever skip a
//! round trip it knows would say no.
//!
//! ## Fail closed, deliberately
//!
//! Every answer that is not an unambiguous `consumed` means **do not run**, and
//! so does every failure to get an answer: a timeout, a 500, a body that does
//! not parse, a TLS error. [`Outcome::Unavailable`] exists so the caller cannot
//! accidentally treat "I could not ask" as "nothing is pending". There is no
//! branch in this module that produces `Consumed` without the control plane
//! having said so.
//!
//! The timeout is one second (§5.3): this call sits in front of a statement a
//! person has already approved, so it must not add a visible wait, and a slow
//! control plane must fail rather than hold the agent.

use std::time::Duration;

use serde_json::{Value, json};

/// How long the control plane has to answer before the statement is refused.
const CONSUME_TIMEOUT: Duration = Duration::from_secs(1);

/// Where to ask, and with which key. Narrower than the full proxy config on
/// purpose: this path has no business holding a database URL.
#[derive(Debug, Clone)]
pub struct Endpoint {
    /// `VERICTO_API_URL`, without a trailing slash.
    pub api_url: String,
    /// The proxy's own key. The agent's identity travels in the body.
    pub api_key: String,
}

/// What the retried statement presents, to be checked against what the approver
/// saw (§9.6). A field this surface cannot produce is `None`, and the control
/// plane then does not compare it — which is what `bound_fields` records.
#[derive(Debug, Clone, Default)]
pub struct Presented {
    pub params_sha256: Option<String>,
    pub tier: Option<String>,
    pub ruleset_version: Option<String>,
    pub trust_label_version: Option<String>,
    pub taint_sources: Option<Vec<String>>,
    pub session_ref: Option<String>,
}

/// The identity the approval belongs to — the **agent's**, not this process's.
#[derive(Debug, Clone)]
pub struct Identity {
    /// `db_user` or `api_key`.
    pub kind: &'static str,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct ConsumeRequest {
    pub database_id: String,
    pub identity: Identity,
    /// sha256 of the exact statement bytes, lowercase hex.
    pub statement_sha256: String,
    pub presented: Presented,
    pub event_id: Option<String>,
}

/// What the control plane said. Only [`Outcome::Consumed`] permits execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Run it, then verify the row count against this bound (§9.7 step 2).
    Consumed {
        approval_id: String,
        approved_rows: Option<u64>,
        /// `exact` | `at_most` | `estimate`, as the control plane spells it.
        approved_bound: Option<String>,
        attempts_left: u32,
    },
    /// A person has not decided yet: the agent gets `PENDING_APPROVAL`.
    Pending {
        approval_id: String,
        expires_at: Option<String>,
        /// The page the approver decides on, as the control plane renders it.
        /// Never built here: this process does not know the dashboard's host,
        /// and a second copy of the path is how it drifts from the link the
        /// notifications send. `None` when the control plane did not send one,
        /// and then nothing is shown rather than a guess.
        approval_url: Option<String>,
    },
    /// Decided against. The reason is shown to the agent so it stops.
    Denied {
        approval_id: String,
        reason: Option<String>,
    },
    /// The request, or the grant, ran out of time.
    Expired { approval_id: Option<String> },
    /// Approved, but something the approver saw has changed (`APPROVAL_STALE`).
    Stale {
        approval_id: String,
        changed: Vec<String>,
    },
    /// Approved and already spent. A single-use grant, used.
    Spent { approval_id: String },
    /// No request has ever been made for these bytes.
    None,
    /// The control plane could not be asked, or did not answer usably. **Not a
    /// grant.** The caller refuses the statement and says the control plane is
    /// unavailable, never that nothing was pending.
    Unavailable { reason: String },
}

impl Outcome {
    /// The one question that decides whether a statement runs. The executor
    /// matches every variant by hand, because each one answers the agent
    /// differently; this is what the tests assert the whole set against, so a
    /// variant added later cannot quietly become runnable.
    #[allow(dead_code)]
    pub fn may_run(&self) -> bool {
        matches!(self, Outcome::Consumed { .. })
    }
}

/// The approval client. Holds one `reqwest::Client`, so connections are reused
/// across calls the way the rule sync's does.
#[derive(Debug, Clone)]
pub struct Client {
    http: reqwest::Client,
    endpoint: Endpoint,
}

impl Client {
    pub fn new(endpoint: Endpoint) -> Self {
        let http = reqwest::Client::builder()
            .timeout(CONSUME_TIMEOUT)
            .redirect(crate::config::same_origin_redirects())
            .build()
            // Same as the rule sync: a client that cannot be built is a
            // programming error, not a runtime condition.
            .expect("failed to build approval HTTP client");
        Self { http, endpoint }
    }

    /// Spend the grant for these exact bytes, or learn why not.
    pub async fn consume(&self, req: &ConsumeRequest) -> Outcome {
        let url = format!("{}/api/v1/approvals/grants/consume", self.endpoint.api_url);
        let body = consume_body(req);
        match self
            .http
            .post(&url)
            .header("X-API-Key", &self.endpoint.api_key)
            .json(&body)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                Ok(v) => parse_consume(&v),
                Err(e) => Outcome::Unavailable {
                    reason: format!("unreadable answer: {e}"),
                },
            },
            Ok(resp) => Outcome::Unavailable {
                reason: format!("HTTP {}", resp.status().as_u16()),
            },
            Err(e) if e.is_timeout() => Outcome::Unavailable {
                reason: "the control plane did not answer in 1s".into(),
            },
            Err(e) => Outcome::Unavailable {
                reason: format!("could not reach the control plane: {e}"),
            },
        }
    }

    /// Give a consumed grant back because the statement committed nothing
    /// (§9.6: 40001, 40P01, 55P03, a timeout). Best effort: a failure here
    /// only costs the agent one approval, so it never blocks anything.
    pub async fn release(&self, approval_id: &str, sqlstate: &str) -> bool {
        let url = format!("{}/api/v1/approvals/grants/release", self.endpoint.api_url);
        self.http
            .post(&url)
            .header("X-API-Key", &self.endpoint.api_key)
            .json(&json!({ "approval_id": approval_id, "sqlstate": sqlstate }))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
    }

    /// What `sql_approval_status` answers: whether a person has decided yet.
    /// Read-only, so a failure is reported as `Unavailable` and nothing else.
    // The tool itself is registered with the rest of phase 1: adding it to the
    // list means changing `tests/mcp-contract/tools.json`, the contract both
    // repositories read, which is its own change. The call it makes is here
    // and tested, so the tool is wiring and not new behaviour.
    #[allow(dead_code)]
    pub async fn status(&self, approval_id: &str) -> Outcome {
        let url = format!(
            "{}/api/v1/approvals/{approval_id}/status",
            self.endpoint.api_url
        );
        match self
            .http
            .get(&url)
            .header("X-API-Key", &self.endpoint.api_key)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                Ok(v) => parse_status(&v),
                Err(e) => Outcome::Unavailable {
                    reason: format!("unreadable answer: {e}"),
                },
            },
            Ok(resp) => Outcome::Unavailable {
                reason: format!("HTTP {}", resp.status().as_u16()),
            },
            Err(e) => Outcome::Unavailable {
                reason: format!("could not reach the control plane: {e}"),
            },
        }
    }
}

/// What opens a request for a statement no one has approved yet (trigger A of
/// the design: the tier, not a policy). Everything here is what the approver
/// will be shown and what the grant will be bound to (§9.6).
#[derive(Debug, Clone)]
pub struct OpenRequest {
    pub database_id: String,
    pub identity: Identity,
    /// The exact bytes that would run, after any rewrite.
    pub statement: String,
    pub dialect: String,
    pub tier: String,
    /// The engine's verdict, shown on the approval page.
    pub verdict: Option<Value>,
    pub presented: Presented,
    /// §9.7 step 1: how many rows it would change, and how that was measured.
    pub preview: Option<Preview>,
}

/// The impact a preview measured. `rows` with `bound: "exact"` is what a
/// rolled-back run reports; a planner estimate is never `exact` and can never
/// be approved as such.
#[derive(Debug, Clone)]
pub struct Preview {
    pub rows: u64,
    pub bound: &'static str,
    pub mode: &'static str,
}

impl Client {
    /// Opens the approval request and returns [`Outcome::Pending`]. A refusal
    /// — including the pending ceiling (HTTP 429) — is [`Outcome::Unavailable`]:
    /// either way the statement does not run, and the agent is told to wait for
    /// a person rather than to retry.
    pub async fn open(&self, req: &OpenRequest) -> Outcome {
        let url = format!("{}/api/v1/approvals/requests", self.endpoint.api_url);
        match self
            .http
            .post(&url)
            .header("X-API-Key", &self.endpoint.api_key)
            .json(&open_body(req))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                Ok(v) => parse_consume(&v),
                Err(e) => Outcome::Unavailable {
                    reason: format!("unreadable answer: {e}"),
                },
            },
            Ok(resp) if resp.status().as_u16() == 429 => Outcome::Unavailable {
                reason: "this identity already has the most pending approvals it is allowed".into(),
            },
            Ok(resp) => Outcome::Unavailable {
                reason: format!("HTTP {}", resp.status().as_u16()),
            },
            Err(e) => Outcome::Unavailable {
                reason: format!("could not reach the control plane: {e}"),
            },
        }
    }
}

/// What opens a request for a statement an approval **policy** covers (trigger
/// B of the design: the rules it broke, not the tier it is).
///
/// Narrower than [`OpenRequest`] because the trigger is narrower: there is no
/// tier, no preview and no verdict to show. What decides it is the set of rules
/// the statement broke, which the control plane checks against the policy row —
/// the bundle's coverage only decided that asking was worth a round trip.
#[derive(Debug, Clone)]
pub struct OpenPolicyRequest {
    pub database_id: String,
    pub identity: Identity,
    /// The exact bytes that would have run.
    pub statement: String,
    pub dialect: String,
    /// Every rule the statement broke, winner first. One of them is not enough:
    /// approving the winner alone would release a statement that also broke
    /// rules nobody was asked about.
    pub rule_codes: Vec<String>,
    /// §6.2: false when the values travelled as bind parameters and nobody saw
    /// them. The policy's `require_literal` decides what that means.
    pub parameters_visible: bool,
    /// Which wire it came in on: `tcp` or `http`. `mcp` has its own endpoint.
    pub source: &'static str,
}

impl Client {
    /// Opens a trigger-B request, or finds the one already pending for the same
    /// bytes. [`Outcome::None`] — the control plane's `none` — means nobody may
    /// be asked: no policy, an identity it does not cover, a rule it did not
    /// cover, or the pending ceiling. The statement stays blocked either way,
    /// so the proxy does not need them apart.
    pub async fn open_policy(&self, req: &OpenPolicyRequest) -> Outcome {
        let url = format!("{}/api/v1/approvals/requests/policy", self.endpoint.api_url);
        match self
            .http
            .post(&url)
            .header("X-API-Key", &self.endpoint.api_key)
            .json(&open_policy_body(req))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                Ok(v) => parse_consume(&v),
                Err(e) => Outcome::Unavailable {
                    reason: format!("unreadable answer: {e}"),
                },
            },
            Ok(resp) => Outcome::Unavailable {
                reason: format!("HTTP {}", resp.status().as_u16()),
            },
            Err(e) if e.is_timeout() => Outcome::Unavailable {
                reason: "the control plane did not answer in 1s".into(),
            },
            Err(e) => Outcome::Unavailable {
                reason: format!("could not reach the control plane: {e}"),
            },
        }
    }
}

/// The body that opens a trigger-B request. Separated from the call, as
/// [`consume_body`].
pub fn open_policy_body(req: &OpenPolicyRequest) -> Value {
    json!({
        "database_id": req.database_id,
        "identity": { "type": req.identity.kind, "value": req.identity.value },
        "statement": req.statement,
        "dialect": req.dialect,
        "rule_codes": req.rule_codes,
        "parameters_visible": req.parameters_visible,
        "source": req.source,
    })
}

/// The body that opens a request. Separated from the call, as [`consume_body`].
pub fn open_body(req: &OpenRequest) -> Value {
    let mut body = json!({
        "database_id": req.database_id,
        "identity": { "type": req.identity.kind, "value": req.identity.value },
        "statement": req.statement,
        "dialect": req.dialect,
        "tier": req.tier,
    });
    let Some(obj) = body.as_object_mut() else {
        return body;
    };
    if let Some(v) = &req.verdict {
        obj.insert("verdict".into(), v.clone());
    }
    let p = &req.presented;
    // The binding fields travel flat here (the control plane stores them), and
    // nested under `presented` on consume (it compares them).
    if let Some(v) = &p.params_sha256 {
        obj.insert("params_sha256".into(), json!(v));
    }
    if let Some(v) = &p.ruleset_version {
        obj.insert("ruleset_version".into(), json!(v));
    }
    if let Some(v) = &p.trust_label_version {
        obj.insert("trust_label_version".into(), json!(v));
    }
    if let Some(v) = &p.taint_sources {
        obj.insert("taint_sources".into(), json!(v));
    }
    if let Some(v) = &p.session_ref {
        obj.insert("session_ref".into(), json!(v));
    }
    if let Some(pv) = &req.preview {
        obj.insert(
            "preview".into(),
            json!({ "rows": pv.rows, "bound": pv.bound, "mode": pv.mode }),
        );
    }
    body
}

/// The request body. Separated from the call so the wire shape is testable
/// without a server.
pub fn consume_body(req: &ConsumeRequest) -> Value {
    let p = &req.presented;
    let mut presented = serde_json::Map::new();
    if let Some(v) = &p.params_sha256 {
        presented.insert("params_sha256".into(), json!(v));
    }
    if let Some(v) = &p.tier {
        presented.insert("tier".into(), json!(v));
    }
    if let Some(v) = &p.ruleset_version {
        presented.insert("ruleset_version".into(), json!(v));
    }
    if let Some(v) = &p.trust_label_version {
        presented.insert("trust_label_version".into(), json!(v));
    }
    // An empty list and an absent one are different facts: `[]` says the host
    // looked and found no untrusted reads, absence says it cannot tell.
    if let Some(v) = &p.taint_sources {
        presented.insert("taint_sources".into(), json!(v));
    }
    if let Some(v) = &p.session_ref {
        presented.insert("session_ref".into(), json!(v));
    }
    let mut body = json!({
        "database_id": req.database_id,
        "identity": { "type": req.identity.kind, "value": req.identity.value },
        "statement_sha256": req.statement_sha256,
        "presented": Value::Object(presented),
    });
    if let Some(id) = &req.event_id
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("event_id".into(), json!(id));
    }
    body
}

/// Reads the consume answer.
///
/// An `outcome` this version does not know is [`Outcome::Unavailable`], never a
/// guess: a control plane that grew a new answer is telling this proxy
/// something it cannot act on, and the safe reading of "I do not understand
/// you" is "do not run the statement".
pub fn parse_consume(v: &Value) -> Outcome {
    let id = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
    match v.get("outcome").and_then(Value::as_str) {
        Some("consumed") => match id("approval_id") {
            Some(approval_id) => Outcome::Consumed {
                approval_id,
                approved_rows: v.get("approved_rows").and_then(Value::as_u64),
                approved_bound: id("approved_bound"),
                attempts_left: v
                    .get("attempts_left")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .min(u64::from(u32::MAX)) as u32,
            },
            // "consumed" without an id is not actionable: the grant could not
            // be given back after a transient failure, and nothing could be
            // audited against it.
            None => Outcome::Unavailable {
                reason: "consumed without an approval_id".into(),
            },
        },
        Some("pending") => match id("approval_id") {
            Some(approval_id) => Outcome::Pending {
                approval_id,
                expires_at: id("expires_at"),
                approval_url: id("approval_url"),
            },
            None => Outcome::Unavailable {
                reason: "pending without an approval_id".into(),
            },
        },
        Some("denied") => match id("approval_id") {
            Some(approval_id) => Outcome::Denied {
                approval_id,
                reason: id("reason"),
            },
            None => Outcome::Unavailable {
                reason: "denied without an approval_id".into(),
            },
        },
        Some("expired") => Outcome::Expired {
            approval_id: id("approval_id"),
        },
        Some("stale") => match id("approval_id") {
            Some(approval_id) => Outcome::Stale {
                approval_id,
                changed: v
                    .get("changed")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
            },
            None => Outcome::Unavailable {
                reason: "stale without an approval_id".into(),
            },
        },
        Some("spent") => match id("approval_id") {
            Some(approval_id) => Outcome::Spent { approval_id },
            None => Outcome::Unavailable {
                reason: "spent without an approval_id".into(),
            },
        },
        Some("none") => Outcome::None,
        Some(other) => Outcome::Unavailable {
            reason: format!("unknown outcome {other:?}"),
        },
        None => Outcome::Unavailable {
            reason: "no outcome in the answer".into(),
        },
    }
}

/// Reads the status answer, whose shape is the request's state rather than an
/// outcome. `runnable` is the control plane's own single answer to "may this
/// run now", and it is the only thing that maps to a grant here.
#[allow(dead_code)] // with `Client::status`, until `sql_approval_status` is listed
pub fn parse_status(v: &Value) -> Outcome {
    let Some(approval_id) = v
        .get("approval_id")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return Outcome::Unavailable {
            reason: "no approval_id in the answer".into(),
        };
    };
    let runnable = v.get("runnable").and_then(Value::as_bool).unwrap_or(false);
    match v.get("status").and_then(Value::as_str) {
        Some("pending") => Outcome::Pending {
            approval_id,
            expires_at: v
                .get("expires_at")
                .and_then(Value::as_str)
                .map(str::to_owned),
            approval_url: v
                .get("approval_url")
                .and_then(Value::as_str)
                .map(str::to_owned),
        },
        Some("denied") => Outcome::Denied {
            approval_id,
            reason: None,
        },
        Some("expired") | Some("cancelled") => Outcome::Expired {
            approval_id: Some(approval_id),
        },
        Some("consumed") => Outcome::Spent { approval_id },
        // Approved but not runnable: observe mode, or a grant already spent.
        // Reported as spent rather than approved, because "approved" would read
        // as permission this answer does not carry.
        Some("approved") if !runnable => Outcome::Spent { approval_id },
        Some("approved") => Outcome::Consumed {
            approval_id,
            approved_rows: v.get("approved_rows").and_then(Value::as_u64),
            approved_bound: v
                .get("approved_bound")
                .and_then(Value::as_str)
                .map(str::to_owned),
            attempts_left: v.get("attempts_left").and_then(Value::as_u64).unwrap_or(0) as u32,
        },
        Some(other) => Outcome::Unavailable {
            reason: format!("unknown status {other:?}"),
        },
        None => Outcome::Unavailable {
            reason: "no status in the answer".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> OpenRequest {
        OpenRequest {
            database_id: "db-1".into(),
            identity: Identity {
                kind: "db_user",
                value: "app".into(),
            },
            statement: "DELETE FROM t WHERE id = 1".into(),
            dialect: "postgres".into(),
            tier: "delete".into(),
            verdict: Some(json!({ "status": "FLAGGED" })),
            presented: Presented {
                tier: Some("delete".into()),
                ruleset_version: Some("v1".into()),
                ..Default::default()
            },
            preview: Some(Preview {
                rows: 1,
                bound: "exact",
                mode: "rollback_run",
            }),
        }
    }

    #[test]
    fn opening_a_request_sends_the_statement_the_tier_and_the_measured_impact() {
        let b = open_body(&open());
        assert_eq!(b["database_id"], "db-1");
        assert_eq!(b["identity"]["type"], "db_user");
        assert_eq!(b["identity"]["value"], "app");
        assert_eq!(b["statement"], "DELETE FROM t WHERE id = 1");
        assert_eq!(b["dialect"], "postgres");
        assert_eq!(b["tier"], "delete");
        assert_eq!(b["verdict"]["status"], "FLAGGED");
        assert_eq!(b["ruleset_version"], "v1");
        assert_eq!(b["preview"]["rows"], 1);
        assert_eq!(b["preview"]["bound"], "exact");
        assert_eq!(b["preview"]["mode"], "rollback_run");
    }

    #[test]
    fn a_field_the_host_cannot_produce_is_absent_not_null() {
        let b = open_body(&open());
        for k in [
            "params_sha256",
            "trust_label_version",
            "taint_sources",
            "session_ref",
        ] {
            assert!(b.get(k).is_none(), "{k} should be absent");
        }
    }

    #[test]
    fn a_preview_that_measured_nothing_is_left_out_so_nothing_can_be_bound() {
        let mut r = open();
        r.preview = None;
        let b = open_body(&r);
        assert!(b.get("preview").is_none());
    }

    #[test]
    fn an_opened_request_reads_back_as_pending() {
        let v = json!({ "outcome": "pending", "approval_id": "a-1", "created": true });
        assert_eq!(
            parse_consume(&v),
            Outcome::Pending {
                approval_id: "a-1".into(),
                expires_at: None,
                approval_url: None
            }
        );
    }

    fn req() -> ConsumeRequest {
        ConsumeRequest {
            database_id: "db-1".into(),
            identity: Identity {
                kind: "api_key",
                value: "key-1".into(),
            },
            statement_sha256: "a".repeat(64),
            presented: Presented {
                tier: Some("write".into()),
                params_sha256: Some("b".repeat(64)),
                ruleset_version: Some("v1".into()),
                ..Default::default()
            },
            event_id: None,
        }
    }

    #[test]
    fn the_body_carries_the_identity_and_only_the_fields_the_host_can_produce() {
        let b = consume_body(&req());
        assert_eq!(b["identity"]["type"], "api_key");
        assert_eq!(b["identity"]["value"], "key-1");
        assert_eq!(b["statement_sha256"], "a".repeat(64));
        let p = b["presented"].as_object().unwrap();
        assert_eq!(p.len(), 3, "{p:?}");
        assert!(p.contains_key("tier") && p.contains_key("params_sha256"));
        // Absent, not null: the control plane treats a missing field as "this
        // surface cannot produce it" and does not compare it.
        assert!(!p.contains_key("taint_sources"));
        assert!(b.get("event_id").is_none());
    }

    #[test]
    fn an_empty_taint_list_is_not_an_absent_one() {
        // `[]` says the host looked and found nothing untrusted; absence says
        // it cannot tell. The staleness check reads them differently.
        let mut r = req();
        r.presented.taint_sources = Some(vec![]);
        let b = consume_body(&r);
        assert_eq!(b["presented"]["taint_sources"], json!([]));
    }

    #[test]
    fn consumed_carries_the_bound_the_executor_has_to_verify() {
        let v = json!({
            "outcome": "consumed",
            "approval_id": "a-1",
            "approved_rows": 3,
            "approved_bound": "exact",
            "attempts_left": 3
        });
        assert_eq!(
            parse_consume(&v),
            Outcome::Consumed {
                approval_id: "a-1".into(),
                approved_rows: Some(3),
                approved_bound: Some("exact".into()),
                attempts_left: 3,
            }
        );
        assert!(parse_consume(&v).may_run());
    }

    #[test]
    fn every_other_outcome_refuses_to_run() {
        for v in [
            json!({ "outcome": "pending", "approval_id": "a-1", "expires_at": "2026-12-28T10:00:00Z" }),
            json!({ "outcome": "denied", "approval_id": "a-1", "reason": "not this table" }),
            json!({ "outcome": "expired", "approval_id": "a-1" }),
            json!({ "outcome": "stale", "approval_id": "a-1", "changed": ["params"] }),
            json!({ "outcome": "spent", "approval_id": "a-1" }),
            json!({ "outcome": "none" }),
        ] {
            assert!(!parse_consume(&v).may_run(), "{v}");
        }
    }

    #[test]
    fn a_pending_answer_keeps_the_id_and_the_expiry() {
        assert_eq!(
            parse_consume(
                &json!({ "outcome": "pending", "approval_id": "a-1", "expires_at": "T" })
            ),
            Outcome::Pending {
                approval_id: "a-1".into(),
                expires_at: Some("T".into()),
                approval_url: None
            }
        );
    }

    #[test]
    fn the_page_a_person_decides_on_is_carried_from_both_routes_and_never_invented() {
        // The host shows this link; it is not built here, so a control plane
        // that sends none leaves `None` and the agent is shown no URL at all.
        let url = "https://console.vericto.com/dashboard/approvals/a-1";
        assert_eq!(
            parse_consume(
                &json!({ "outcome": "pending", "approval_id": "a-1", "approval_url": url })
            ),
            Outcome::Pending {
                approval_id: "a-1".into(),
                expires_at: None,
                approval_url: Some(url.into())
            }
        );
        assert_eq!(
            parse_status(
                &json!({ "approval_id": "a-1", "status": "pending", "approval_url": url })
            ),
            Outcome::Pending {
                approval_id: "a-1".into(),
                expires_at: None,
                approval_url: Some(url.into())
            }
        );
        assert!(matches!(
            parse_consume(&json!({ "outcome": "pending", "approval_id": "a-1" })),
            Outcome::Pending {
                approval_url: None,
                ..
            }
        ));
    }

    #[test]
    fn a_denial_keeps_the_reason_the_agent_is_shown() {
        assert_eq!(
            parse_consume(&json!({ "outcome": "denied", "approval_id": "a-1", "reason": "no" })),
            Outcome::Denied {
                approval_id: "a-1".into(),
                reason: Some("no".into())
            }
        );
    }

    #[test]
    fn stale_says_which_bound_field_moved() {
        assert_eq!(
            parse_consume(
                &json!({ "outcome": "stale", "approval_id": "a-1", "changed": ["tier", "taint"] })
            ),
            Outcome::Stale {
                approval_id: "a-1".into(),
                changed: vec!["tier".into(), "taint".into()]
            }
        );
    }

    #[test]
    fn an_answer_this_version_does_not_understand_is_not_a_grant() {
        // A control plane that grew a new outcome is saying something this
        // proxy cannot act on. "I do not understand you" must read as "do not
        // run", never as "nothing was pending".
        for v in [
            json!({ "outcome": "half_approved", "approval_id": "a-1" }),
            json!({ "approval_id": "a-1" }),
            json!({}),
            json!({ "outcome": "consumed" }),
            json!({ "outcome": "pending" }),
            json!({ "outcome": "stale" }),
        ] {
            let o = parse_consume(&v);
            assert!(!o.may_run(), "{v}");
            assert!(matches!(o, Outcome::Unavailable { .. }), "{v} gave {o:?}");
        }
    }

    #[test]
    fn status_runs_only_what_the_control_plane_calls_runnable() {
        let approved_live = json!({
            "approval_id": "a-1", "status": "approved", "runnable": true,
            "approved_rows": 5, "approved_bound": "at_most", "attempts_left": 2
        });
        assert!(parse_status(&approved_live).may_run());

        // Approved in observe mode, or already spent: `runnable` is false and
        // the word "approved" alone must not be read as permission.
        let approved_observe =
            json!({ "approval_id": "a-1", "status": "approved", "runnable": false });
        assert_eq!(
            parse_status(&approved_observe),
            Outcome::Spent {
                approval_id: "a-1".into()
            }
        );

        // A missing `runnable` defaults to false, so an older or partial answer
        // cannot be read as permission either.
        let no_flag = json!({ "approval_id": "a-1", "status": "approved" });
        assert!(!parse_status(&no_flag).may_run());
    }

    #[test]
    fn status_maps_the_rest_of_the_states() {
        let s = |st: &str| json!({ "approval_id": "a-1", "status": st, "runnable": false });
        assert!(matches!(
            parse_status(&s("pending")),
            Outcome::Pending { .. }
        ));
        assert!(matches!(parse_status(&s("denied")), Outcome::Denied { .. }));
        assert!(matches!(
            parse_status(&s("expired")),
            Outcome::Expired { .. }
        ));
        assert!(matches!(
            parse_status(&s("cancelled")),
            Outcome::Expired { .. }
        ));
        assert!(matches!(
            parse_status(&s("consumed")),
            Outcome::Spent { .. }
        ));
        assert!(matches!(
            parse_status(&s("invented")),
            Outcome::Unavailable { .. }
        ));
        assert!(matches!(
            parse_status(&json!({ "status": "approved" })),
            Outcome::Unavailable { .. }
        ));
    }
}
