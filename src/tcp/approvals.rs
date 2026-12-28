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
//! Nothing outside the tests calls this yet. The session's block path — the
//! `sha256`, the consume round trip and the `PENDING_APPROVAL` answer — is the
//! next piece of phase 2; this lands first so the bundle field and the match
//! are settled before the hot path is touched, and until then every block is
//! answered exactly as it was.
#![allow(dead_code)]

use std::collections::BTreeSet;

use serde_json::Value;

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
