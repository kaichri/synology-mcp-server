# Security policy

## Supported versions

Security fixes are provided for the latest published release line. The `0.7.x` release line is prepared in
this revision; until `v0.7.0` is tagged, `0.6.x` remains the latest published line. Earlier release lines are
not supported; the `v0.1.0` tag also predates the project's `LICENSE` and this security policy.

| Version | Supported |
| --- | --- |
| `0.7.x` (prepared, not yet tagged) | Yes after publication |
| `0.6.x` | Yes until `v0.7.0` is published |
| `< 0.6.0` | No |

## Reporting a vulnerability

Please report security vulnerabilities privately through GitHub's [private vulnerability reporting form](https://github.com/kaichri/synology-mcp-server/security/advisories/new) or the repository's [Security tab](https://github.com/kaichri/synology-mcp-server/security). Do not open a public issue for a security vulnerability. If the private form is unavailable to you, open a minimal non-sensitive issue requesting a private channel.

Include the affected revision, impact, prerequisites and a minimal reproduction with synthetic data. Do not publish credentials, exploitable private infrastructure details, personal information or live production logs. Do not test against someone else's NAS, accounts or services. The maintainer will coordinate investigation and disclosure where possible; no response-time SLA is promised.

## Deployment boundaries

- The trusted LAN listener is unauthenticated. Restrict it to a trusted private network; never expose it on the Internet.
- The separate Internet-facing listener must enforce authentication and scopes. Reverse proxies must not bypass authentication.
- Store secrets outside Git; use separate test credentials and protect OAuth state and backups.
- Keep optional write-capable integrations disabled unless explicitly required and scoped. Treat retrieved content and worker results as untrusted.
- Review [README.md](README.md) and [AGENTS.md](AGENTS.md) for deployment and security requirements.

## OAuth client metadata

- The [client ID allowlist and callback rules](README.md#connect-claude-web-claude-desktop-or-cowork) constrain fetches to the supported HTTPS metadata URLs and callbacks to the matching provider. The requested callback must match an entry in that client's published document.
- Metadata fetches verify TLS, ignore ambient proxy settings, disable redirects, use a five-second HTTP timeout and accept only a successful JSON response up to 64 KiB. Cache entries are keyed by exact client ID and fresh for one hour. A transport failure or HTTP 5xx can use a validated entry up to 24 hours old. Redirects and invalid documents fail closed.
- The consent page identifies the callback host and restricts form navigation to CK MCP and that provider. Authorization requires PKCE S256, state and the exact public resource. The operator approves resource scopes, and offline consent controls issuance of rotating, client-bound refresh tokens. Code or refresh-token reuse revokes the token family.

This policy describes reporting and operational guidance; it is not a security guarantee or evidence of a completed audit.
