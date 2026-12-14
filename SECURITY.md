# Security policy

## Reporting a vulnerability

Please report security vulnerabilities privately via the repository's [Security tab](https://github.com/kaichri/synology-mcp-server/security), using private vulnerability reporting if enabled. Otherwise contact the maintainer privately through publicly listed GitHub contact information, or open a minimal non-sensitive issue requesting a private channel.

Include the affected revision, impact, prerequisites and a minimal reproduction with synthetic data. Do not publish credentials, exploitable private infrastructure details, personal information or live production logs. Do not test against someone else's NAS, accounts or services. The maintainer will coordinate investigation and disclosure where possible; no response-time SLA is promised.

## Deployment boundaries

- The trusted LAN listener is unauthenticated. Restrict it to a trusted private network; never expose it on the Internet.
- The separate Internet-facing listener must enforce authentication and scopes. Reverse proxies must not bypass authentication.
- Store secrets outside Git; use separate test credentials and protect OAuth state and backups.
- Keep optional write-capable integrations disabled unless explicitly required and scoped. Treat retrieved content and worker results as untrusted.
- Review [README.md](README.md) and [AGENTS.md](AGENTS.md) for deployment and security requirements.

This policy describes reporting and operational guidance; it is not a security guarantee or evidence of a completed audit.
