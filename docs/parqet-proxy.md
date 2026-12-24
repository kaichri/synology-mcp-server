# Parqet proxy

CK MCP can mirror the official [Parqet MCP server](https://developer.parqet.com/docs/give-ai-portfolio-context-with-the-parqet-mcp).
Clients then need only CK MCP. Tool names, descriptions, schemas, arguments, results and errors are passed on as they
are; new and changed tools appear on their own. CK MCP holds no tool list, no Parqet REST client and no Parqet logic.
OpenPortfolio has its own, independent connection to Parqet and is not involved.

## Access

Only the granted CK MCP scopes count, for `tools/list` and for `tools/call`, and they are the same for every client:

| Tool | Scope |
| --- | --- |
| Parqet sets `readOnlyHint: true` | `mcp:read` |
| everything else, including a missing or unclear hint | `mcp:write` |

A grant that belongs to an authenticated client is required. The LAN listener and the static legacy token have none and do
not see these tools. OpenClaw has a grant with the single scope `mcp:read` through its own token and sees the read tools
([setup](openclaw-search-provider.md#regular-read-access-as-an-mcp-server)). A grant without `mcp:write` neither lists nor calls the write tools. CK MCP trusts the
hint of Parqet. Only `_meta.securitySchemes` and `securitySchemes` are replaced by those of CK MCP.

## Connect

1. Create a private integration with **read** and **write** in the [Developer Console](https://developer.parqet.com/console/integrations).
   Its redirect URL is `https://<CK-MCP-HOST>/oauth/parqet/callback`. It counts towards the limit of the Parqet plan.
2. Open `https://<CK-MCP-HOST>/oauth/parqet`, enter the CK MCP login and the client ID, and choose the portfolios at Parqet.
3. Refresh the tool list in the clients.

The same page shows the state and disconnects. No environment variable is needed; without a connection nothing changes.

## Behaviour

- **Tokens** are in the existing OAuth database (mode 0600), beside the signing key, and never in a log. Parqet replaces
  both tokens with every renewal and the old access token ends at once. So one renewal runs at a time, waits for running
  calls and finishes even if its request is cancelled. After a restored backup a new sign-in is to be expected.
- **Reads** are repeated once after HTTP 400, 401 or 404 (token or session no longer valid), never after a timeout.
- **Writes** are sent exactly once. Right before, a fresh `tools/list` proves token, session and access. If the outcome is
  unknown (timeout, dropped connection, 5xx), the error says so; check the data in Parqet before trying again.
- **Outage:** the last known tools stay listed, all other CK MCP tools are unaffected.
- **Limits:** 60 seconds and 32 MB per call; the tool list is reused for five minutes.
- Prompts and the server instructions of Parqet are not mirrored; a Parqet tool returns the same instructions.

## Known limitation on the side of Parqet

`parqet_delete_activities` is forwarded and answered correctly, but a successful deletion has not been proven. In a test
portfolio on 2026-12-24 Parqet answered `none_deleted` for a valid activity, identically through CK MCP and through the
official server. Parqet gave no reason; a limit of the plan is plausible but not confirmed. Holdings beyond such a limit
can also show the value `1` in every amount. CK MCP passes both on unchanged.
