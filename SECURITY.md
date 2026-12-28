# Security Policy

Security fixes are applied to the latest version on the `main` branch.

## Reporting a Vulnerability

Use GitHub private vulnerability reporting from the repository's **Security** tab when available. Include the affected version, steps to reproduce with synthetic data, and the expected and actual behavior. Do not include real credentials or logs.

A command that no rule matches is a detection gap, not a vulnerability. A call that reaches the server although a loaded rule matches it is a vulnerability.

## Security Model

- Messages are parsed once and re-serialized, so the server receives exactly what was checked.
- If a check fails with an error, the call is blocked. For the Claude Code hook this also needs `"onFailure": "block"`.
- If an included rule cannot be loaded, it refuses to start.
- With `--audit` nothing is blocked, not even when a check fails.
- Nothing is sent over the network, and rules are only read from local files.
- `events.jsonl` can hold commands and paths. Known token formats are redacted; other sensitive text may remain. The file is moved to `events.old.jsonl` at 20 MB, which replaces the previous one.
- The wrapped server runs with the same permissions as the client. rulegatemcp does not isolate it.
- Rules block the usual ways to edit the settings of the agent and of rulegatemcp, but not every way. An agent that finds another one can disable the gate.
