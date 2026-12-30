// SPDX-FileCopyrightText: 2026 Vericto S.A.S.
// SPDX-License-Identifier: AGPL-3.0-only

//! URL-mode elicitation: the one thing this server asks its client for.
//!
//! When a statement is waiting for a person, the agent is told so in the tool
//! result — but the agent is not the person. A host that declares the
//! `elicitation` capability with `url` mode can show the approval page itself
//! (MCP 2025-11-25, Client/Elicitation), so the human sees the link in the
//! client instead of having the agent relay it. **The approval still happens on
//! Vericto's page**: this sends a URL and nothing else.
//!
//! Form mode is never used here, in either direction. A form is data the client
//! fills in, and an autonomous host can fill in its own — a "yes" collected
//! that way is the agent approving itself, which is the one thing this feature
//! exists to prevent. The spec says the same for anything sensitive.
//!
//! ## What is sent
//!
//! ```text
//! → {"jsonrpc":"2.0","id":"vericto-elicit-1","method":"elicitation/create",
//!    "params":{"mode":"url","elicitationId":"<approval_id>",
//!              "url":"https://…/dashboard/approvals/<approval_id>",
//!              "message":"…"}}
//! ← {"jsonrpc":"2.0","id":"vericto-elicit-1","result":{"action":"accept"}}
//! ```
//!
//! `accept` is consent to open the link, not a decision on the statement, so
//! none of the three actions changes what the agent is told: the statement
//! stays blocked until the control plane says a grant was consumed. The answer
//! is correlated and logged, and nothing waits on it — a tool call never hangs
//! on a person reading a dialog.
//!
//! The URL carries no credential and is not pre-authenticated (spec, Safe URL
//! Handling): it is the dashboard's own page for an approval id, and whoever
//! opens it still has to sign in to the workspace and hold a role the policy
//! names. A client that was never sent the link cannot reach the decision.
//!
//! ## Transports
//!
//! stdio only. The Streamable HTTP transport here answers GET and DELETE with
//! 405, so it has no stream to send a server-initiated request on; over HTTP
//! the URL is still in the tool result, where the host can render it.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

/// Ids this server gives its own requests. JSON-RPC ids are per-direction, so a
/// collision with a client's id is not possible, but a prefix makes it obvious
/// in a transcript who asked — and it is what [`Channel::deliver`] matches on,
/// so a client's own response can never be mistaken for one of these.
const ID_PREFIX: &str = "vericto-elicit-";

/// How long a client has to answer before the entry is dropped. Only the log
/// line is lost: nothing is waiting on it.
const ANSWER_WINDOW: std::time::Duration = std::time::Duration::from_secs(300);

/// The outbound half of one stdio session.
///
/// The sender is **weak** on purpose: the session ends when stdin closes, and
/// the writer task must end with it. A strong clone held here — or in the task
/// that waits for an answer — would keep stdout open for as long as anything
/// might still want to write, which is how a server that was told to stop
/// hangs instead.
pub struct Channel {
    out: mpsc::WeakUnboundedSender<String>,
    pending: Mutex<HashMap<String, oneshot::Sender<Value>>>,
    next: AtomicU64,
}

impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("elicit::Channel").finish_non_exhaustive()
    }
}

impl Channel {
    pub fn new(out: &mpsc::UnboundedSender<String>) -> Self {
        Self {
            out: out.downgrade(),
            pending: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
        }
    }

    /// Asks the client to show `url` for `approval_id`. Returns false when the
    /// request could not be written (the session is ending); the caller does
    /// not change its answer either way.
    pub fn open_url(
        self: &std::sync::Arc<Self>,
        approval_id: &str,
        url: &str,
        message: &str,
    ) -> bool {
        let id = format!("{ID_PREFIX}{}", self.next.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel();
        if let Ok(mut p) = self.pending.lock() {
            p.insert(id.clone(), tx);
        }
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "elicitation/create",
            "params": {
                "mode": "url",
                // The approval's own id: a client that gets a completion
                // notification one day can tie it back to this request, and a
                // transcript ties it to the audit row without a second id.
                "elicitationId": approval_id,
                "url": url,
                "message": message,
            }
        });
        let written = self
            .out
            .upgrade()
            .is_some_and(|out| out.send(req.to_string()).is_ok());
        if !written {
            if let Ok(mut p) = self.pending.lock() {
                p.remove(&id);
            }
            return false;
        }
        let me = std::sync::Arc::downgrade(self);
        let approval_id = approval_id.to_owned();
        tokio::spawn(async move {
            match tokio::time::timeout(ANSWER_WINDOW, rx).await {
                Ok(Ok(answer)) => {
                    let action = answer
                        .get("result")
                        .and_then(|r| r.get("action"))
                        .and_then(Value::as_str)
                        .unwrap_or("unreadable");
                    tracing::debug!(
                        approval_id,
                        action,
                        "the client answered the approval elicitation"
                    );
                }
                // Dropped sender or no answer inside the window: the person may
                // still be deciding on the page. Nothing to undo.
                _ => {
                    if let Some(ch) = me.upgrade() {
                        if let Ok(mut p) = ch.pending.lock() {
                            p.remove(&id);
                        }
                    }
                    tracing::debug!(approval_id, "the client did not answer the elicitation");
                }
            }
        });
        true
    }

    /// Routes one incoming message to the request it answers. `true` when it
    /// was one of ours and must not be handled as a request.
    pub fn deliver(&self, msg: &Value) -> bool {
        if msg.get("method").is_some() {
            return false;
        }
        let Some(id) = msg.get("id").and_then(Value::as_str) else {
            return false;
        };
        if !id.starts_with(ID_PREFIX) {
            return false;
        }
        let waiting = self.pending.lock().ok().and_then(|mut p| p.remove(id));
        match waiting {
            Some(tx) => {
                let _ = tx.send(msg.clone());
                true
            }
            // A duplicate answer, or one that arrived after the window. Still
            // ours, so it is not handled as a request either.
            None => true,
        }
    }
}

/// Whether a client's declared capabilities include URL-mode elicitation.
///
/// `"elicitation": {}` is form mode only (spec, Capabilities: an empty object
/// is backwards compatibility for form), and this server must not send a mode
/// the client did not declare — a client that gets one answers -32602.
pub fn declares_url_mode(capabilities: Option<&Value>) -> bool {
    capabilities
        .and_then(|c| c.get("elicitation"))
        .and_then(Value::as_object)
        .is_some_and(|e| e.contains_key("url"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_client_that_declared_url_mode_is_sent_one() {
        let yes = json!({ "elicitation": { "form": {}, "url": {} } });
        assert!(declares_url_mode(Some(&yes)));
        assert!(declares_url_mode(Some(
            &json!({ "elicitation": { "url": {} } })
        )));
        // Form only, in both spellings, and the capability absent altogether.
        assert!(!declares_url_mode(Some(&json!({ "elicitation": {} }))));
        assert!(!declares_url_mode(Some(
            &json!({ "elicitation": { "form": {} } })
        )));
        assert!(!declares_url_mode(Some(&json!({ "tools": {} }))));
        assert!(!declares_url_mode(None));
        // A non-object capability is not a declaration of anything.
        assert!(!declares_url_mode(Some(&json!({ "elicitation": true }))));
    }

    #[tokio::test]
    async fn the_request_is_url_mode_and_carries_the_approval_id() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let ch = std::sync::Arc::new(Channel::new(&tx));
        assert!(ch.open_url(
            "a-1",
            "https://example.test/dashboard/approvals/a-1",
            "please"
        ));
        let line = rx.recv().await.expect("a request was written");
        let v: Value = serde_json::from_str(&line).expect("valid JSON-RPC");
        assert_eq!(v["method"], "elicitation/create");
        assert_eq!(v["params"]["mode"], "url");
        assert_eq!(v["params"]["elicitationId"], "a-1");
        assert_eq!(
            v["params"]["url"],
            "https://example.test/dashboard/approvals/a-1"
        );
        assert_eq!(v["params"]["message"], "please");
        // Never a form: no schema goes out on this path.
        assert!(v["params"].get("requestedSchema").is_none());
        assert!(
            v["id"].as_str().is_some_and(|i| i.starts_with(ID_PREFIX)),
            "{v}"
        );
    }

    #[tokio::test]
    async fn an_answer_is_matched_to_its_request_and_everything_else_is_left_alone() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let ch = std::sync::Arc::new(Channel::new(&tx));
        ch.open_url("a-1", "https://example.test/a-1", "please");
        let v: Value = serde_json::from_str(&rx.recv().await.unwrap()).unwrap();
        let id = v["id"].as_str().unwrap().to_string();

        assert!(
            ch.deliver(&json!({ "jsonrpc": "2.0", "id": id, "result": { "action": "accept" } }))
        );
        // A second copy of the same answer is still ours, so it is not handled
        // as a request; it simply has nothing left to wake.
        assert!(
            ch.deliver(&json!({ "jsonrpc": "2.0", "id": id, "result": { "action": "accept" } }))
        );
        // The client's own traffic is not ours: a request, and a response to
        // something this server never sent.
        assert!(!ch.deliver(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })));
        assert!(!ch.deliver(&json!({ "jsonrpc": "2.0", "id": 1, "result": {} })));
        assert!(!ch.deliver(&json!({ "jsonrpc": "2.0", "id": "other-7", "result": {} })));
    }

    #[tokio::test]
    async fn a_closed_session_is_reported_rather_than_queued() {
        let (tx, rx) = mpsc::unbounded_channel::<String>();
        drop(rx);
        let ch = std::sync::Arc::new(Channel::new(&tx));
        assert!(!ch.open_url("a-1", "https://example.test/a-1", "please"));

        // And once the writer itself is gone there is nothing to upgrade to:
        // this is what lets a session that closed stdin actually end.
        let (tx2, mut rx2) = mpsc::unbounded_channel::<String>();
        let ch2 = std::sync::Arc::new(Channel::new(&tx2));
        drop(tx2);
        assert!(!ch2.open_url("a-2", "https://example.test/a-2", "please"));
        rx2.close();
    }
}
