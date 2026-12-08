# PostgreSQL wire behaviour

How the proxy behaves on the PostgreSQL protocol itself: where a local reply is
placed in a pipeline, when a prepared statement is checked again, and which
cases close the session instead of risking a wrong answer. The MySQL
differences are at the end.

None of this changes which statements are refused — that is
[What it blocks](../README.md#what-it-blocks) and the rules in
[vericto-engine](https://github.com/vericto/engine). This page is about the
protocol mechanics underneath that decision, which matter when a client
pipelines, prepares statements, or streams a `COPY`.

## Response ordering in a pipeline

A refusal is written by the proxy, not by the database, so it has no upstream
response cycle to arrive in. It is placed at the exact position its cycle would
have occupied: after every earlier pipelined result, never before one. The same
applies to session-context replies the proxy answers itself.

Backend messages are framed before anything is inserted, so a large `DataRow` or
a `COPY` message is never split in half by a synthetic reply. A client that
pipelines three statements and has the middle one refused reads the three
results in the order it sent them.

## Prepared statements

Named and unnamed prepared SQL is checked again at `Bind` and at `Execute` when
any of these changed since the verdict was reached: the ruleset, the workspace
policy, the signed bundle, the principal, or the session context.

Business policies that may read the time (`time.*`) are re-evaluated on **every**
`Execute`, because a verdict that depended on the hour cannot be reused once the
hour changes. Every other policy keeps the verdict it reached under the same
rules, policy, bundle and session context. See
[CONFIGURATION.md](CONFIGURATION.md#business-policy-rules-preview-off-by-default).

If a refresh means a mask or a `rewrite_limit` would now require **different SQL**
than the statement the client prepared, the proxy cannot rewrite what is already
planned. It answers `VERICTO-PREPARED-STALE`, and the client must close the
statement and prepare it again.

A portal retains the plan it bound, even after the statement it was prepared
from is closed or replaced.

## Cases that close the session

Two cases end the connection rather than answer:

- **`COPY BOTH` / replication.** There is no safe position for a synthetic reply
  in a bidirectional stream, so the session closes instead of risking
  mis-ordering.
- **A `FunctionCall` denied by an agent-access policy.** The ordering marker the
  proxy would otherwise send is a `Query`, and that would change unnamed-statement
  state behind the client's back.

## MySQL

MySQL does not refresh a prepared statement: it is checked when it is prepared,
and not re-evaluated when it is later executed. A rules or policy change
therefore reaches new statements, not the ones a long-lived session already
prepared. The ordering guarantees above are specific to the PostgreSQL protocol.

## Where this is tested

`src/tcp/fake_pg_tests.rs` drives these cases through the real session
entrypoint against a scripted PostgreSQL, including the pipelined orderings and
the `ReadyForQuery` status of a refused statement. For assertion-based coverage
of the extended protocol, prepared-policy refresh, TLS/SCRAM, cancellation,
`COPY` and PostgreSQL 18 against a real server, run
[`examples/postgres-wire-article/run.sh`](../examples/postgres-wire-article/README.md).
