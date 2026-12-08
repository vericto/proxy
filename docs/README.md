# Reference

The [README](../README.md) is the tour: what the proxy refuses, how to run it,
and the few variables you need to start. These pages are the detail behind each
of its sections, in the order you are likely to need them.

| Page | What it answers |
|---|---|
| [CONFIGURATION.md](CONFIGURATION.md) | Every variable that is not required: the control-plane link and its telemetry buffer, TLS on each hop, query admission limits, business policy rules, the health check, metrics, CPU sizing, and the MySQL specifics. |
| [MCP.md](MCP.md) | `vericto-proxy mcp`: giving an agent an `execute_sql` tool and no database credential. Setup per client, hard mode, the HTTP transport for a team, the tools, limits and errors. |
| [SENSITIVE_COLUMNS.md](SENSITIVE_COLUMNS.md) | What `block`, `flag` and `mask` tags do on the wire, what a rewrite guarantees, and when the proxy blocks rather than rewrite. |
| [AGENT_ACCESS.md](AGENT_ACCESS.md) | Per-database-user allowlists: how a statement is checked, why the session identity cannot change, name resolution, and the kill switch. |
| [POSTGRES_WIRE.md](POSTGRES_WIRE.md) | Protocol mechanics: where a refusal lands in a pipeline, when a prepared statement is checked again, which cases close the session, and how MySQL differs. |
| [SUPPLY_CHAIN.md](SUPPLY_CHAIN.md) | Verifying an image or an archive before deploying it: provenance, the SBOM, the offline check for releases up to 5.2.0, and the license texts that ship inside. |
| [PERFORMANCE.md](PERFORMANCE.md) | The CI performance gate and its threshold, PGO and LTO release builds, the allocator, and TLS cost. |

Rules and parser behaviour are not here: the ruleset, the AST paths and the rule
codes live in [vericto-engine](https://github.com/vericto/engine), which this
proxy embeds as a library.

To run from source, run the tests or build the image, see
[CONTRIBUTING.md](../CONTRIBUTING.md).
