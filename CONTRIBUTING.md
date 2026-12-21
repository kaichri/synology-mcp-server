# Contributing to Synology MCP Server

Contributions and reproducible bug reports are welcome. For substantial changes, open an issue first with a minimal synthetic reproduction and the expected behavior.

## Development

Read [AGENTS.md](AGENTS.md) and [SECURITY.md](SECURITY.md) before changing code.

Use Python 3.14.11 and an isolated virtual environment as documented in the README. Install development dependencies and run the offline suite:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

## Pull requests

- Keep changes focused; include positive and negative tests and document compatibility changes.
- Report the exact commands run, results and remaining limitations.
- Preserve listener authentication boundaries and external write scopes; keep optional integrations optional. Update tool schema snapshots when interfaces change.
- Use placeholders and synthetic fixtures. Never submit real credentials, private addresses, personal information or production logs.
- Do not use production NAS services, live credentials or paid provider calls for ordinary contributions.
- Report vulnerabilities privately as described in SECURITY.md.
- Submit only material you are entitled to contribute under the repository license.
