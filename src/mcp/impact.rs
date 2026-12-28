// SPDX-FileCopyrightText: 2026 Vericto S.A.S.
// SPDX-License-Identifier: AGPL-3.0-only

//! Impact verification of an approved write (design "MCP execution modes"
//! §9.7): the approver approves a statement **and its effect**, and this is
//! where the effect is checked.
//!
//! The check runs *inside* the statement's own transaction, with its row locks
//! still held, so nothing can change between the check and the `COMMIT`. Two
//! pure pieces live here, because both are decisions and neither needs I/O:
//!
//!   1. [`rows_from_tag`] — how many rows the statement actually touched, read
//!      from the `CommandComplete` tag PostgreSQL already sends.
//!   2. [`impact_verdict`] — whether that number is what the approver allowed.
//!
//! Keeping them pure is the point: the rule that decides whether a write
//! commits must be readable and testable without a database, and must not be
//! able to fail open through an I/O path.
//!
//! The executor is `execute::run_approved` (§9.7 step 2), which rolls back
//! everything this module does not answer [`Impact::Commit`] for. No tier above
//! `read` reaches it in production in any case: the write gate (§9.11) keeps
//! `Runtime::tiers_above_read` false
//! (`docs/design/agent-statement-approvals.md` in `vericto-fmw`).

/// What the executor does after the statement, before `COMMIT` (§9.7 step 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Impact {
    /// The count is what the approver allowed, and under the tier's cap: commit.
    Commit,
    /// A different number of rows than the approval was bound to: roll back.
    Mismatch {
        approved: u64,
        actual: u64,
        bound: Bound,
    },
    /// Within the approval but above the tier's own ceiling: roll back.
    /// Checked separately from the approval because the cap is the workspace's
    /// limit and an approver cannot raise it.
    CapExceeded { cap: u64, actual: u64 },
    /// The statement ran but said nothing about how many rows it touched, so
    /// the effect cannot be verified. Rolls back: an unverifiable write is not
    /// an approved write.
    Unverifiable,
}

/// What the approver bound the statement to (§9.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// Exactly N rows. The default, because drift then fails safe.
    Exact,
    /// At most N rows — chosen when the preview could only estimate.
    AtMost,
}

impl Bound {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "exact" => Some(Self::Exact),
            "at_most" => Some(Self::AtMost),
            // `estimate` describes a PREVIEW, never an approval: the planner's
            // number is not a promise, so it cannot bound an execution. The
            // control plane makes the approver choose `at_most` instead, and a
            // value arriving here is a contract violation, not a bound.
            _ => None,
        }
    }

    /// How the control plane spells it, for the answers and the events.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::AtMost => "at_most",
        }
    }
}

/// The affected-row count from a `CommandComplete` tag.
///
/// PostgreSQL sends `DELETE 3`, `UPDATE 7`, `INSERT 0 5` (the `0` is the
/// long-dead OID field) and `MERGE 4`. `SELECT n` is a row count too, but a
/// `SELECT` never reaches this path.
///
/// `None` means the tag carries no count — a DDL statement, or anything whose
/// shape this does not recognise. The caller must treat that as
/// [`Impact::Unverifiable`] and roll back rather than guess zero: a write whose
/// effect is unknown must not commit on an approval that named a number.
pub fn rows_from_tag(tag: &str) -> Option<u64> {
    let mut parts = tag.split(' ');
    let verb = parts.next()?;
    let rest: Vec<&str> = parts.collect();
    match (verb, rest.as_slice()) {
        // INSERT is the only one with the OID field in front of the count.
        ("INSERT", [_oid, n]) => n.parse().ok(),
        ("UPDATE" | "DELETE" | "MERGE" | "SELECT" | "COPY" | "FETCH" | "MOVE", [n]) => {
            n.parse().ok()
        }
        _ => None,
    }
}

/// Whether an approved statement may commit.
///
/// `actual` is what the statement reported, `approved` and `bound` are what the
/// person agreed to, and `cap` is the tier's own ceiling. The order matters: the
/// approval is checked first, because "you approved 3 rows and this touched
/// 3000" is the finding worth reporting, and only then the cap, which is the
/// workspace's own limit on top of any approval.
pub fn impact_verdict(approved: u64, bound: Bound, actual: Option<u64>, cap: u64) -> Impact {
    let Some(actual) = actual else {
        return Impact::Unverifiable;
    };
    let within = match bound {
        Bound::Exact => actual == approved,
        Bound::AtMost => actual <= approved,
    };
    if !within {
        return Impact::Mismatch {
            approved,
            actual,
            bound,
        };
    }
    if actual > cap {
        return Impact::CapExceeded { cap, actual };
    }
    Impact::Commit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bound_spells_itself_the_way_the_control_plane_does() {
        for s in ["exact", "at_most"] {
            assert_eq!(Bound::parse(s).map(Bound::as_str), Some(s));
        }
    }

    #[test]
    fn row_counts_come_from_the_command_tag() {
        assert_eq!(rows_from_tag("DELETE 3"), Some(3));
        assert_eq!(rows_from_tag("UPDATE 7"), Some(7));
        assert_eq!(rows_from_tag("MERGE 4"), Some(4));
        // INSERT carries the dead OID field before the count.
        assert_eq!(rows_from_tag("INSERT 0 5"), Some(5));
        assert_eq!(rows_from_tag("SELECT 12"), Some(12));
        // Zero rows is a count, not an absence: a DELETE that matched nothing
        // must be comparable with an approval for 0.
        assert_eq!(rows_from_tag("DELETE 0"), Some(0));
    }

    #[test]
    fn a_tag_without_a_count_is_not_a_zero() {
        // DDL and anything unrecognised: the caller rolls back rather than
        // treating "no number" as "no rows".
        for tag in [
            "CREATE TABLE",
            "ALTER TABLE",
            "DROP INDEX",
            "BEGIN",
            "COMMIT",
            "",
            "INSERT 0",
            "DELETE",
            "DELETE three",
            "DELETE -1",
            "UPDATE 3 4",
        ] {
            assert_eq!(rows_from_tag(tag), None, "{tag:?}");
        }
    }

    #[test]
    fn exactly_n_commits_only_on_n() {
        assert_eq!(
            impact_verdict(3, Bound::Exact, Some(3), 1000),
            Impact::Commit
        );
        assert_eq!(
            impact_verdict(3, Bound::Exact, Some(2), 1000),
            Impact::Mismatch {
                approved: 3,
                actual: 2,
                bound: Bound::Exact
            }
        );
        // Fewer rows is a mismatch too: the approver agreed to a specific
        // effect, and "less than you approved" still is not it.
        assert_eq!(
            impact_verdict(3, Bound::Exact, Some(4), 1000),
            Impact::Mismatch {
                approved: 3,
                actual: 4,
                bound: Bound::Exact
            }
        );
    }

    #[test]
    fn at_most_n_commits_up_to_n() {
        assert_eq!(
            impact_verdict(10, Bound::AtMost, Some(0), 1000),
            Impact::Commit
        );
        assert_eq!(
            impact_verdict(10, Bound::AtMost, Some(10), 1000),
            Impact::Commit
        );
        assert_eq!(
            impact_verdict(10, Bound::AtMost, Some(11), 1000),
            Impact::Mismatch {
                approved: 10,
                actual: 11,
                bound: Bound::AtMost
            }
        );
    }

    #[test]
    fn the_cap_bounds_an_approval_it_cannot_raise() {
        // Inside the approval, above the workspace's own ceiling. An approver
        // may not hand out more than the tier allows.
        assert_eq!(
            impact_verdict(5_000, Bound::AtMost, Some(2_000), 1_000),
            Impact::CapExceeded {
                cap: 1_000,
                actual: 2_000
            }
        );
        // At the cap exactly is allowed: it is a ceiling, not a strict bound.
        assert_eq!(
            impact_verdict(1_000, Bound::AtMost, Some(1_000), 1_000),
            Impact::Commit
        );
    }

    #[test]
    fn the_approval_is_reported_before_the_cap() {
        // Both are violated. The mismatch is the one a person needs to see:
        // "you approved 3 and it touched 9000" explains what happened; "above
        // the cap" would hide that the statement did something else entirely.
        assert_eq!(
            impact_verdict(3, Bound::Exact, Some(9_000), 1_000),
            Impact::Mismatch {
                approved: 3,
                actual: 9_000,
                bound: Bound::Exact
            }
        );
    }

    #[test]
    fn an_unverifiable_statement_never_commits() {
        // No count: DDL, or a tag this does not know. Rolling back is the only
        // safe answer — committing would honour a numeric approval against an
        // effect nobody measured.
        assert_eq!(
            impact_verdict(3, Bound::Exact, None, 1000),
            Impact::Unverifiable
        );
        assert_eq!(
            impact_verdict(0, Bound::AtMost, None, 1000),
            Impact::Unverifiable
        );
        assert_eq!(
            impact_verdict(3, Bound::Exact, rows_from_tag("CREATE TABLE"), 1000),
            Impact::Unverifiable
        );
    }

    #[test]
    fn only_a_real_bound_parses() {
        assert_eq!(Bound::parse("exact"), Some(Bound::Exact));
        assert_eq!(Bound::parse("at_most"), Some(Bound::AtMost));
        // A planner estimate describes a preview, not an approval.
        assert_eq!(Bound::parse("estimate"), None);
        assert_eq!(Bound::parse(""), None);
        assert_eq!(Bound::parse("EXACT"), None);
    }
}
