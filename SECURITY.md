# Security Policy — Project ANIMA

## Supported Versions
| Version | Supported |
| --- | --- |
| 1.7.x | Yes |
| < 1.7.0 | No (upgrade immediately for C-1 / C-2 hardening) |

## Deployment Hardening Requirements
- **HTTP Sidecar (`anima_sidecar.py`):** Binding any non-loopback address (`0.0.0.0`, VPC IP) fails closed unless `ANIMA_API_TOKEN` is set to at least 32 characters.
- **MCP Server (`anima_mcp.py`):** Runs in quarantine-only mode by default (`ANIMA_AGENT_WRITE=0`) so a guarded agent cannot overwrite or erase human-verified facts.
- **Audit Chain (`verify-audit`):** Set `ANIMA_AUDIT_KEY` (or `ANIMA_AUDIT_KEY_FILE` outside the DB directory) for keyed 256-bit HMAC-SHA256 chaining, and pin the head hash with `--expect-head <hash>`.
- **Git Pre-Commit Hook:** Note that `git commit --no-verify` bypasses local hooks by Git design; enforce ANIMA in CI as well.

## Reporting a Vulnerability
Email `arnanandi77@gmail.com` with reproduction steps. Do not open public issues for unpatched security bugs.
