// SPDX-FileCopyrightText: 2026 Vericto S.A.S.
// SPDX-License-Identifier: AGPL-3.0-only

//! Which blocks on the TCP path may become approval requests (design
//! "Agent statement approvals" §4, phase 2).
//!
//! A block is offered for approval only when **every** rule it broke is one an
//! approval policy may waive. That set is published in the signed rules bundle,
//! so the match is local: §4 trades a control channel for one round trip on a
//! path that is already rare, and a round trip on *every* block would not be
//! rare. No `approvals` section means no approval path — the proxy blocks as it
//! always did, which is how this ships before the control plane turns it on.
//!
//! The section is read fail-safe, entry by entry, like the kill switch and the
//! principals: a malformed section leaves the feature off rather than failing
//! the sync, because the same bundle carries the rules that do the blocking.
//!
//! ## The section is a pre-filter, and only a pre-filter
//!
//! A bundle is signature-checked only with policy rules on (4.16.0) or in `mcp`
//! mode, so on a plain TCP deployment this section arrives unverified. That is
//! acceptable for exactly one reason: coverage cannot release anything. The
//! widest possible forgery makes a block cost one authenticated round trip to
//! the control plane, which then answers from the policy row — and a narrowed
//! one leaves the block answered as it always was. Nothing here is permission.
//!
//! ## Nothing here lets a statement run
//!
//! [`Runtime::ask`] records that a person was asked and returns the sentence the
//! client is told. The statement is refused on every path, including the one
//! where the control plane says it was approved: spending a grant needs
//! `policy_mode = enforce`, which the control plane still refuses to set.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::Value;

use crate::mcp::approvals::{ConsumeRequest, Identity, OpenPolicyRequest, Outcome, Presented};
use crate::tcp::rules_sync::BundleWatch;

/// Rules no approval may ever waive, whatever a policy says.
///
/// These are configuration, not a judgement call: the kill switch is somebody
/// stopping the agent, the allowlist is what the agent may touch at all, and a
/// sensitive column is a column somebody tagged. Approving around any of them
/// would be approving around the control itself.
///
/// The control plane holds the same list in `NEVER_APPROVABLE` and in migration
/// 133's CHECK. It is repeated here on purpose: a bundle that published one of
/// these — through a bug, or because somebody edited the row under the CHECK —
/// must not make it approvable on this side either.
pub const NEVER_APPROVABLE: [&str; 3] = ["VERICTO-085", "VERICTO-087", "VERICTO-105"];

/// What the bundle says a block may be asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Covered {
    /// The rule codes an approval may waive.
    codes: BTreeSet<String>,
    /// The rule classes an approval may waive. The proxy does not resolve a rule
    /// to its class, so a non-empty list means the codes alone cannot decide
    /// coverage: [`covers`](Covered::covers) then defers every block to the
    /// control plane instead of refusing it here.
    ///
    /// Deferring, not refusing, because this is a pre-filter: too wide costs a
    /// round trip on a rare path, too narrow refuses a block a policy covered
    /// and no request is ever made. Only one of those is a correctness bug.
    classes: BTreeSet<String>,
    /// §6.2: offer the approval only when the parameter values are visible. A
    /// statement whose bind values nobody saw cannot be approved for *those*
    /// values, because the approver never saw which ones they were.
    require_literal: bool,
}

impl Covered {
    /// Reads the bundle's `approvals` section. `None` — the feature is off —
    /// for an absent section, a malformed one, or one that covers nothing.
    ///
    /// ```json
    /// {
    ///   "rule_codes": ["VERICTO-021", "VERICTO-034"],
    ///   "rule_classes": [],
    ///   "require_literal": true
    /// }
    /// ```
    ///
    /// `require_literal` defaults to **true**: a bundle that forgot to say gets
    /// the stricter reading, not the looser one.
    pub fn from_sync(section: &Value) -> Option<Covered> {
        let obj = section.as_object()?;
        let listed = obj
            .get("rule_codes")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut codes = BTreeSet::new();
        for v in listed {
            let Some(code) = v.as_str() else {
                tracing::warn!("An approval rule code that is not a string was skipped");
                continue;
            };
            let code = code.trim().to_ascii_uppercase();
            if code.is_empty() {
                continue;
            }
            if NEVER_APPROVABLE.contains(&code.as_str()) {
                tracing::warn!(
                    %code,
                    "The bundle offered a rule that can never be waived; it stays unapprovable"
                );
                continue;
            }
            codes.insert(code);
        }
        let mut classes = BTreeSet::new();
        for v in obj
            .get("rule_classes")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            match v.as_str() {
                Some(c) if !c.trim().is_empty() => {
                    classes.insert(c.trim().to_string());
                }
                Some(_) => {}
                None => tracing::warn!("An approval rule class that is not a string was skipped"),
            }
        }
        // Covering nothing is the feature off, not a `Covered` that matches nothing.
        if codes.is_empty() && classes.is_empty() {
            return None;
        }
        let require_literal = obj
            .get("require_literal")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        Some(Covered {
            codes,
            classes,
            require_literal,
        })
    }

    /// Whether a person may be asked about a block that broke exactly `codes`.
    ///
    /// Every code must be covered, and there must be at least one: a block with
    /// no rule code attached is not a block anybody can reason about, so it is
    /// never offered. "All of them" rather than "the winner" because the winner
    /// is only the rule that decided the block — approving it would release a
    /// statement that also broke rules nobody was asked about.
    pub fn covers<'a, I: IntoIterator<Item = &'a str>>(&self, codes: I) -> bool {
        let mut any = false;
        let mut all_by_code = true;
        for code in codes {
            any = true;
            if !self.codes.contains(&code.to_ascii_uppercase()) {
                all_by_code = false;
            }
        }
        // A class list the proxy cannot resolve makes the code set an incomplete
        // picture of the coverage, so the answer has to come from the side that
        // holds the policy.
        any && (all_by_code || !self.classes.is_empty())
    }

    /// §6.2, read by the caller before it asks: with this on, a statement whose
    /// parameters were sent as bind values is blocked as it always was.
    pub fn require_literal(&self) -> bool {
        self.require_literal
    }

    /// How many codes are covered — for the startup log, never for a decision.
    pub fn len(&self) -> usize {
        self.codes.len()
    }

    /// Whether coverage is decided by class as well as by code, in which case
    /// [`covers`](Covered::covers) defers rather than refuses.
    pub fn defers_to_control_plane(&self) -> bool {
        !self.classes.is_empty()
    }
}

/// The identity of the statement an approval is for: `sha256` of the exact
/// bytes that would run.
///
/// The bytes, not a normalized form: an approval is for the statement the
/// approver read. Two statements that differ only in whitespace are two
/// statements here, which costs a second approval and buys the guarantee that
/// what runs is what was shown.
pub fn statement_hash(bytes: &[u8]) -> String {
    crate::mcp::identity::sha256_hex(bytes)
}

/// The block a person might be asked about, as the session knows it.
#[derive(Debug, Clone)]
pub struct Blocked<'a> {
    /// The exact bytes that would have run, after any rewrite.
    pub statement: &'a str,
    /// `postgres` | `mysql`.
    pub dialect: &'static str,
    /// The database user the session authenticated as. `None` — a block before
    /// the session has a user — is never asked about: a request with nobody to
    /// bind it to is a request nobody can decide.
    pub db_user: Option<&'a str>,
    /// Every rule the statement broke, winner first.
    pub rule_codes: Vec<String>,
    /// False when the values travelled as bind parameters, which on the wire
    /// means a Parse the proxy evaluated with placeholders: nobody has seen the
    /// values, so nobody can approve *those* values (§6.2).
    pub parameters_visible: bool,
}

/// Every rule a blocked statement broke, winner first.
///
/// The engine's reported violations are the set, and the winning code is added
/// when it is not among them — which a block the proxy raised itself produces.
/// Wider is the safe way to be wrong here: an extra code can only stop the block
/// being offered, while a missing one would ask a person about less than the
/// statement actually did.
pub fn broken_rules(
    rule_code: &str,
    violations: &[vericto_engine::ReportedViolation],
) -> Vec<String> {
    let mut codes: Vec<String> = violations.iter().map(|v| v.rule_code.clone()).collect();
    if !codes.iter().any(|c| c == rule_code) {
        codes.insert(0, rule_code.to_string());
    }
    codes
}

/// Whether this block is worth a round trip, by the bundle's coverage alone.
///
/// Separated from [`Runtime::ask`] so the filter is tested without a server.
/// Wider than the control plane's own match on purpose — see [`Covered`].
pub fn askable(covered: &Covered, block: &Blocked<'_>) -> bool {
    if block.db_user.is_none() {
        return false;
    }
    if covered.require_literal() && !block.parameters_visible {
        return false;
    }
    covered.covers(block.rule_codes.iter().map(String::as_str))
}

/// What the client is told, appended to the block it was already going to get.
///
/// `None` is the plain block: nobody was asked, and the agent learns nothing it
/// could act on. Every other answer names the approval, because an agent told
/// only "blocked" rephrases the statement — and a rephrased statement is a
/// different statement, which no approval covers.
///
/// Separated from the round trip so each wording is tested without a server.
pub fn note_for(outcome: &Outcome) -> Option<String> {
    const DO_NOT_REPHRASE: &str = "Do not rephrase it: a rephrased statement is a different \
         statement and no approval covers it.";
    match outcome {
        Outcome::Pending {
            approval_id,
            approval_url,
            ..
        } => Some(format!(
            "A person has been asked to approve this exact statement (approval {approval_id}). \
             It stays blocked until somebody decides.{} {DO_NOT_REPHRASE}",
            // The page the control plane renders, when it sent one. On this wire
            // there is nothing to show it in, so the agent is given the link to
            // pass to a person — never to open itself.
            approval_url
                .as_deref()
                .map(|u| format!(" They decide at {u}; show them the link."))
                .unwrap_or_default()
        )),
        Outcome::Denied {
            approval_id,
            reason,
        } => Some(match reason {
            Some(why) => format!(
                "A person refused this exact statement (approval {approval_id}): {why}. \
                 Stop and report it; do not retry it. {DO_NOT_REPHRASE}"
            ),
            None => format!(
                "A person refused this exact statement (approval {approval_id}). \
                 Stop and report it; do not retry it. {DO_NOT_REPHRASE}"
            ),
        }),
        Outcome::Expired { approval_id } => Some(match approval_id {
            Some(id) => format!(
                "Nobody decided on this statement before the request expired (approval {id}). \
                 It stays blocked; ask a person directly."
            ),
            None => "The approval request for this statement expired before anybody decided. \
                 It stays blocked; ask a person directly."
                .to_string(),
        }),
        Outcome::Stale {
            approval_id,
            changed,
        } => Some(format!(
            "This statement was approved (approval {approval_id}), but {} changed since, so the \
             approval no longer covers what would run.",
            if changed.is_empty() {
                "something a person saw".to_string()
            } else {
                changed.join(", ")
            }
        )),
        Outcome::Spent { approval_id } => Some(format!(
            "The approval for this statement has already been used (approval {approval_id}). \
             Running it again needs a new one."
        )),
        // Approved, and this release cannot act on that. Reachable only against a
        // control plane that set `policy_mode = enforce`, which `setPolicyMode`
        // refuses until the surfaces that spend a grant ship. Said plainly rather
        // than hidden, because the alternative is an agent that was told "blocked"
        // about a statement a person approved.
        Outcome::Consumed { approval_id, .. } => {
            tracing::error!(
                %approval_id,
                "The control plane released a grant this release cannot spend on the TCP path; \
                 the statement stays blocked and the grant is gone"
            );
            Some(format!(
                "A person approved this statement (approval {approval_id}), but this proxy cannot \
                 run an approved statement yet; it stays blocked."
            ))
        }
        // Not "nothing is pending": "I could not ask". Saying so is what keeps the
        // agent from reading the plain block as a verdict on the statement.
        Outcome::Unavailable { reason } => {
            tracing::warn!(%reason, "Could not ask anybody about a blocked statement");
            Some(
                "A person could not be asked about this statement right now; it stays blocked."
                    .to_string(),
            )
        }
        // The control plane said nobody may be asked. The agent is told nothing
        // extra: there is no approval to wait for, and naming the absence of one
        // only invites a retry.
        Outcome::None => None,
    }
}

/// What the block path needs to ask a person: the coverage the sync publishes,
/// the client that asks, and the database the request belongs to.
///
/// Built only when the control-plane link is on and `VERICTO_DATABASE_ID` is
/// set. Without either there is nowhere to ask and no row to ask against, so
/// `None` here is the proxy that blocks exactly as it always did.
pub struct Runtime {
    watch: Arc<BundleWatch>,
    client: crate::mcp::approvals::Client,
    database_id: String,
}

impl Runtime {
    pub fn new(
        watch: Arc<BundleWatch>,
        endpoint: crate::mcp::approvals::Endpoint,
        database_id: String,
    ) -> Self {
        Self {
            watch,
            client: crate::mcp::approvals::Client::new(endpoint),
            database_id,
        }
    }

    /// Asks about a block, and answers with the sentence to append to it.
    ///
    /// Two calls on the first block of a statement, one on every retry: consume
    /// answers what a person decided, and only its [`Outcome::None`] — nobody has
    /// ever been asked about these bytes — opens the request. Consume first
    /// because it is the only answer that carries a *decision*: opening alone
    /// would re-ask after a refusal and tell the agent to keep waiting for a
    /// person who already said no.
    ///
    /// Both calls are bounded at one second by the client. A control plane that
    /// does not answer makes the block slower, never different.
    pub async fn ask(&self, block: &Blocked<'_>) -> Option<String> {
        let covered = self.watch.approvals()?;
        if !askable(&covered, block) {
            return None;
        }
        let user = block.db_user?;
        let identity = Identity {
            kind: "db_user",
            value: user.to_string(),
        };
        let outcome = self
            .client
            .consume(&ConsumeRequest {
                database_id: self.database_id.clone(),
                identity: identity.clone(),
                statement_sha256: statement_hash(block.statement.as_bytes()),
                // Nothing is presented: the trigger-B open binds none of the §9.6
                // fields, so a value sent here would be compared against a NULL
                // and could only ever be ignored. Presenting it anyway would read
                // as a binding that exists.
                presented: Presented::default(),
                event_id: None,
            })
            .await;
        let outcome = match outcome {
            Outcome::None => {
                self.client
                    .open_policy(&OpenPolicyRequest {
                        database_id: self.database_id.clone(),
                        identity,
                        statement: block.statement.to_string(),
                        dialect: block.dialect.to_string(),
                        rule_codes: block.rule_codes.clone(),
                        parameters_visible: block.parameters_visible,
                        source: "tcp",
                    })
                    .await
            }
            decided => decided,
        };
        note_for(&outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn covered(v: Value) -> Option<Covered> {
        Covered::from_sync(&v)
    }

    #[test]
    fn no_section_is_the_feature_off() {
        assert_eq!(covered(Value::Null), None);
        assert_eq!(covered(json!({})), None);
        assert_eq!(covered(json!({ "rule_codes": [] })), None, "covers nothing");
        assert_eq!(
            covered(json!({ "rule_codes": [], "rule_classes": [] })),
            None,
            "covers nothing by either route"
        );
        assert_eq!(covered(json!({ "rule_codes": "VERICTO-021" })), None);
        assert_eq!(covered(json!([1, 2])), None);
    }

    #[test]
    fn a_class_the_proxy_cannot_resolve_defers_instead_of_refusing() {
        // The proxy does not know which class a rule belongs to. Refusing the
        // block here would mean a policy that covers by class never produces a
        // request at all; asking costs one round trip on a rare path.
        let c = covered(json!({ "rule_codes": ["VERICTO-021"], "rule_classes": ["destructive"] }))
            .unwrap();
        assert!(c.defers_to_control_plane());
        assert!(c.covers(["VERICTO-021"]), "covered by code");
        assert!(
            c.covers(["VERICTO-050"]),
            "not covered by code, but a class might cover it: ask"
        );
        assert!(
            !c.covers(std::iter::empty()),
            "a block with no rule code is still never offered"
        );

        // Classes only, no codes at all: the section is still live.
        let only = covered(json!({ "rule_codes": [], "rule_classes": ["destructive"] })).unwrap();
        assert!(only.covers(["VERICTO-050"]));
        assert_eq!(only.len(), 0);

        // And with no classes the code set is the whole answer.
        let codes = covered(json!({ "rule_codes": ["VERICTO-021"] })).unwrap();
        assert!(!codes.defers_to_control_plane());
        assert!(!codes.covers(["VERICTO-050"]));
    }

    #[test]
    fn a_malformed_class_entry_is_skipped_not_fatal() {
        let c = covered(json!({
            "rule_codes": ["VERICTO-021"],
            "rule_classes": [null, 7, "  ", "destructive"]
        }))
        .unwrap();
        assert!(c.defers_to_control_plane());
        assert_eq!(
            covered(json!({ "rule_codes": [], "rule_classes": [null, "  "] })),
            None,
            "a class list with nothing usable in it covers nothing"
        );
    }

    #[test]
    fn the_codes_are_read_case_insensitively_and_trimmed() {
        let c = covered(json!({ "rule_codes": [" vericto-021 ", "VERICTO-034"] })).unwrap();
        assert!(c.covers(["VERICTO-021"]));
        assert!(c.covers(["vericto-034"]));
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn a_malformed_entry_is_skipped_not_fatal() {
        let c = covered(json!({ "rule_codes": [null, 7, "", "VERICTO-021"] })).unwrap();
        assert_eq!(c.len(), 1);
        assert!(c.covers(["VERICTO-021"]));
    }

    #[test]
    fn a_rule_that_can_never_be_waived_stays_unapprovable() {
        let c = covered(json!({
            "rule_codes": ["VERICTO-021", "VERICTO-105", "vericto-087", "VERICTO-085"]
        }))
        .unwrap();
        assert_eq!(c.len(), 1, "only the approvable code survived");
        for never in NEVER_APPROVABLE {
            assert!(!c.covers([never]), "{never} became approvable");
        }
        // And a section that offers nothing *but* those leaves the feature off.
        assert_eq!(covered(json!({ "rule_codes": NEVER_APPROVABLE })), None);
    }

    #[test]
    fn every_code_must_be_covered_or_nobody_is_asked() {
        let c = covered(json!({ "rule_codes": ["VERICTO-021", "VERICTO-034"] })).unwrap();
        assert!(c.covers(["VERICTO-021"]));
        assert!(c.covers(["VERICTO-021", "VERICTO-034"]));
        assert!(
            !c.covers(["VERICTO-021", "VERICTO-050"]),
            "a statement that also broke an uncovered rule is not offered"
        );
        assert!(!c.covers(["VERICTO-050"]));
        assert!(
            !c.covers(std::iter::empty()),
            "a block with no rule code is never offered"
        );
    }

    #[test]
    fn require_literal_defaults_to_the_strict_reading() {
        assert!(
            covered(json!({ "rule_codes": ["VERICTO-021"] }))
                .unwrap()
                .require_literal(),
            "a bundle that did not say gets the strict reading"
        );
        assert!(
            !covered(json!({ "rule_codes": ["VERICTO-021"], "require_literal": false }))
                .unwrap()
                .require_literal()
        );
        assert!(
            covered(json!({ "rule_codes": ["VERICTO-021"], "require_literal": "no" }))
                .unwrap()
                .require_literal(),
            "a non-boolean is not a way to turn it off"
        );
    }

    fn blocked(codes: &[&str]) -> Blocked<'static> {
        Blocked {
            statement: "DELETE FROM users",
            dialect: "postgres",
            db_user: Some("app"),
            rule_codes: codes.iter().map(|c| c.to_string()).collect(),
            parameters_visible: true,
        }
    }

    #[test]
    fn a_block_is_only_asked_about_when_every_rule_it_broke_is_waivable() {
        let c = covered(json!({ "rule_codes": ["VERICTO-021", "VERICTO-034"] })).unwrap();
        assert!(askable(&c, &blocked(&["VERICTO-021"])));
        assert!(askable(&c, &blocked(&["VERICTO-021", "VERICTO-034"])));
        assert!(
            !askable(&c, &blocked(&["VERICTO-021", "VERICTO-050"])),
            "it also broke a rule nobody may waive on this policy"
        );
        assert!(
            !askable(&c, &blocked(&[])),
            "a block with no rule code is never offered"
        );
    }

    fn violation(code: &str) -> vericto_engine::ReportedViolation {
        vericto_engine::ReportedViolation {
            rule_id: format!("id-{code}"),
            rule_code: code.to_string(),
            severity: vericto_engine::Severity::High,
            action: vericto_engine::EnforcementAction::Block,
            ast_node_path: "DeleteStmt".into(),
            estimated_rows_affected: None,
            suggested_safe_query: None,
        }
    }

    #[test]
    fn the_rule_set_is_every_rule_broken_and_never_only_the_winner() {
        // Approving the winner alone would release a statement that also broke
        // rules nobody was asked about.
        assert_eq!(
            broken_rules(
                "VERICTO-021",
                &[violation("VERICTO-021"), violation("VERICTO-034")]
            ),
            vec!["VERICTO-021", "VERICTO-034"]
        );
        // A block the proxy raised itself reports no violations; the winner is
        // still a rule the statement broke.
        assert_eq!(broken_rules("VERICTO-105", &[]), vec!["VERICTO-105"]);
        // And a winner the engine did not list is added, not assumed present.
        assert_eq!(
            broken_rules("VERICTO-900", &[violation("VERICTO-021")]),
            vec!["VERICTO-900", "VERICTO-021"]
        );
    }

    #[test]
    fn a_session_with_no_user_is_never_asked_about() {
        // A request has to belong to somebody: the identity is what a policy
        // covers, what the ceiling counts and what the grant is bound to.
        let c = covered(json!({ "rule_codes": ["VERICTO-021"] })).unwrap();
        let mut b = blocked(&["VERICTO-021"]);
        b.db_user = None;
        assert!(!askable(&c, &b));
    }

    #[test]
    fn values_nobody_saw_are_not_offered_while_require_literal_is_on() {
        let strict = covered(json!({ "rule_codes": ["VERICTO-021"] })).unwrap();
        let mut b = blocked(&["VERICTO-021"]);
        b.parameters_visible = false;
        assert!(
            !askable(&strict, &b),
            "approving a statement whose bind values nobody read would approve every value"
        );
        assert!(askable(&strict, &blocked(&["VERICTO-021"])));

        // Off, the round trip is worth making: the control plane decides.
        let loose =
            covered(json!({ "rule_codes": ["VERICTO-021"], "require_literal": false })).unwrap();
        assert!(askable(&loose, &b));
    }

    #[test]
    fn nobody_asked_means_the_plain_block_and_nothing_else() {
        // The one answer that must add no sentence: there is no approval to wait
        // for, and naming its absence would only invite a retry.
        assert_eq!(note_for(&Outcome::None), None);
    }

    #[test]
    fn every_other_answer_names_the_approval_and_refuses_the_statement() {
        let cases = [
            Outcome::Pending {
                approval_id: "ap-1".into(),
                expires_at: None,
                approval_url: None,
            },
            Outcome::Denied {
                approval_id: "ap-1".into(),
                reason: Some("not on a Friday".into()),
            },
            Outcome::Denied {
                approval_id: "ap-1".into(),
                reason: None,
            },
            Outcome::Expired {
                approval_id: Some("ap-1".into()),
            },
            Outcome::Stale {
                approval_id: "ap-1".into(),
                changed: vec!["ruleset_version".into()],
            },
            Outcome::Spent {
                approval_id: "ap-1".into(),
            },
            Outcome::Consumed {
                approval_id: "ap-1".into(),
                approved_rows: Some(1),
                approved_bound: Some("exact".into()),
                attempts_left: 1,
            },
        ];
        for outcome in &cases {
            let note = note_for(outcome).unwrap_or_else(|| panic!("{outcome:?} said nothing"));
            assert!(
                note.contains("ap-1"),
                "{outcome:?} did not name the approval: {note}"
            );
            assert!(
                !note.to_lowercase().contains("you may run")
                    && !note.to_lowercase().contains("proceed"),
                "{outcome:?} reads as permission: {note}"
            );
        }
    }

    #[test]
    fn the_wordings_say_what_the_agent_should_do() {
        let pending = note_for(&Outcome::Pending {
            approval_id: "ap-1".into(),
            expires_at: None,
            approval_url: None,
        })
        .unwrap();
        assert!(pending.contains("has been asked"));
        assert!(
            pending.contains("Do not rephrase"),
            "the one instruction that matters while a person decides: {pending}"
        );
        // No URL from the control plane, no URL in the note: this wire has no
        // way to know the dashboard's host, so nothing is invented.
        assert!(!pending.contains("http"), "{pending}");

        let with_page = note_for(&Outcome::Pending {
            approval_id: "ap-1".into(),
            expires_at: None,
            approval_url: Some("https://console.vericto.test/dashboard/approvals/ap-1".into()),
        })
        .unwrap();
        assert!(
            with_page.contains("https://console.vericto.test/dashboard/approvals/ap-1"),
            "{with_page}"
        );
        // Told to show it to a person, never to open it: an agent that opens an
        // approval page is the agent approving itself.
        assert!(with_page.contains("show them the link"), "{with_page}");

        let denied = note_for(&Outcome::Denied {
            approval_id: "ap-1".into(),
            reason: Some("not on a Friday".into()),
        })
        .unwrap();
        assert!(denied.contains("refused"), "{denied}");
        assert!(denied.contains("not on a Friday"), "{denied}");

        let stale = note_for(&Outcome::Stale {
            approval_id: "ap-1".into(),
            changed: vec!["ruleset_version".into(), "params_sha256".into()],
        })
        .unwrap();
        assert!(stale.contains("ruleset_version, params_sha256"), "{stale}");

        // A stale answer with nothing listed still has to read as a sentence.
        let bare = note_for(&Outcome::Stale {
            approval_id: "ap-1".into(),
            changed: Vec::new(),
        })
        .unwrap();
        assert!(bare.contains("something a person saw"), "{bare}");
    }

    #[test]
    fn a_control_plane_that_could_not_be_asked_says_so() {
        // Never "nothing is pending": the agent would read the plain block as a
        // verdict and rephrase around it.
        let note = note_for(&Outcome::Unavailable {
            reason: "HTTP 503".into(),
        })
        .unwrap();
        assert!(note.contains("could not be asked"), "{note}");
        assert!(note.contains("stays blocked"), "{note}");
        assert!(
            !note.contains("503"),
            "the agent is not told how the control plane failed: {note}"
        );
    }

    #[test]
    fn the_trigger_b_body_carries_every_rule_and_says_which_wire_it_came_in_on() {
        let body = crate::mcp::approvals::open_policy_body(&OpenPolicyRequest {
            database_id: "db-1".into(),
            identity: Identity {
                kind: "db_user",
                value: "app".into(),
            },
            statement: "DELETE FROM users".into(),
            dialect: "postgres".into(),
            rule_codes: vec!["VERICTO-021".into(), "VERICTO-034".into()],
            parameters_visible: false,
            source: "tcp",
        });
        assert_eq!(body["database_id"], "db-1");
        assert_eq!(body["identity"]["type"], "db_user");
        assert_eq!(body["identity"]["value"], "app");
        assert_eq!(body["statement"], "DELETE FROM users");
        assert_eq!(body["dialect"], "postgres");
        assert_eq!(body["rule_codes"][0], "VERICTO-021");
        assert_eq!(body["rule_codes"][1], "VERICTO-034");
        assert_eq!(body["parameters_visible"], false);
        assert_eq!(body["source"], "tcp");
        // No tier and no preview: this trigger has neither, and sending an empty
        // one would record a binding the approver never saw.
        for absent in ["tier", "preview", "verdict", "params_sha256"] {
            assert!(body.get(absent).is_none(), "{absent} should not be sent");
        }
    }

    #[test]
    fn the_hash_is_of_the_exact_bytes() {
        let a = statement_hash(b"DELETE FROM users WHERE id = 1");
        assert_eq!(a.len(), 64);
        assert_eq!(a, statement_hash(b"DELETE FROM users WHERE id = 1"));
        assert_ne!(
            a,
            statement_hash(b"DELETE  FROM users WHERE id = 1"),
            "whitespace is part of what the approver read"
        );
        assert_ne!(
            a,
            statement_hash(b"delete from users where id = 1"),
            "case is part of what the approver read"
        );
        assert_eq!(
            statement_hash(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "the SHA-256 of no bytes, pinned so the hash cannot change shape"
        );
    }
}
