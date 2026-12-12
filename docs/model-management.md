# Gateway model management

Target OpenClaw v2026.10.8. The [HTTP plugin allowlist](https://github.com/openclaw/openclaw/blob/v2026.10.8/extensions/admin-http-rpc/src/methods.ts) excludes sessions.patch, models.probe and sessions.usage. The resource registry handles files. Gateway state instead has its own revision, redaction, merge semantics, and reload lifecycle. Two MCP tools keep those boundaries distinct. No new service, direct database access or config file mounts.

## Read and preview

* openclaw_models_get with view config returns filtered defaults, explicit agent settings, effective agent choices, logical Telegram topic overrides, catalog counts, selected auth facts and revision. Null can mean inherited or unavailable. The configured map contains aliases and settings. Only modelPolicy.allow restricts overrides on migrated configurations.
* view catalog takes provider, model (full reference), agent_id, limit 1–100, offset and optional refresh. Compare successive ID sets for discovery. A ready catalog and static authentication do not prove inference, quota, feature support, pricing or provider uptime. Unknown fields remain null. Never assume a preset's backend. No direct outbound requests from CK MCP to model servers.
* view job with job_id shows expected agentTurn route and recent observed native run metadata. A fallback, job-specific behavior, session override or preset can change the outcome. The heartbeat is special. view usage reports native aggregate estimates and quota windows. Never treat missing data or zero estimates as a bill.
* openclaw_models_update takes expected_revision, changes, target and dry_run (default true). For example use target defaults with changes {"thinking":"medium"}, agent:demo with {"primary":"demo/model"}, topic:research with {"primary":null}, alias:demo/model with {"alias":"research"}, or allowlist with {"allow":["demo/model","demo/backup"]}. Use complete ordered fallbacks. Removing every fallback or widening policy is blocked. Existing topic membership and delivery are preserved. Active session overrides take precedence over channels.modelByChannel. Never use a group-wide key to emulate a topic.

## Change control

Read RPCs added in the model path only are models.list, models.authStatus, usage.status, usage.cost, config.get and config.schema.lookup. Only config.patch may write through this path. No passthrough. Read-only LAN discovery and OAuth read are supported. Model writes require the OAuth listener, mcp:write, OPENCLAW_ALLOW_WRITE and server approvals. Legacy bearer cannot write. Do not mount writable policy or use the job registry for approvals.

After separate approval, install a read-only operator policy at /run/config/model-policy.json outside the build context. Example structure using fictional IDs follows.

    {"approved":{"demo/model":{"tested":true,"testedAt":0,"runtime":"codex","costApproved":true}},
     "plans":[],"endpoints":{}}

Approve each route including retained fallbacks only after checking account, actual tool use, allowed costs, streaming, structured output if needed and runtime. Use unreported only after verifying an unreported runtime independently. Revoke stale attestations. Add only the reviewed planId to plans, resubmit same revision, target and changes with dry_run false and plan_id. Remove approval after use. No policy means no new model activation. Preview checks catalog, available authentication, thinking, model policy and hot reload. Native full schema validation occurs at commit. Provider overrides can change implicit runtime. Custom OpenAI-compatible routes should not be assumed to run under Codex.

Before patch, a mode 0600 inverse is exclusively created under /data/model-<planId>.json. The Gateway compares config.get hash as baseHash and validates its merged config. CK checks the acknowledged revision, source projection, active hash and health. MODEL_VERIFY_REQUIRED means unknown outcome. Do not retry. Inspect config.get and health as operator, compare with the preview, preserve a secure full backup and check for other edits. If the intended revision alone committed, apply the recorded inverse via native config.patch with the current verified baseHash and applicable replacePaths. Review newly introduced parent maps before removal. Re-read state and health. On divergence resolve manually. Do not expose recovery files over MCP. The inverse does not restore external effects. No automatic fallback to config.set.

Cron uses existing openclaw_cron_add and openclaw_cron_update. For a model edit supply the previous expected_config_revision and patch {"payload":{"kind":"agentTurn","model":"demo/model"}}. Null clears model, thinking or fallbacks independently. Keep the original payload kind. Inspect cron.get before and after. Archive previous payload overrides privately and reverse with the new revision. Job updates use their own optimistic revision and do not participate in config.patch transactions.

## Private endpoints

Only target endpoint:local-demo with {"register":true} is accepted for an operator-defined entry. No URL input. Rule keys in endpoints are local-prefixed slugs. Define ip (dedicated RFC1918 literal), port, managementHosts (include all NAS and management IPs), api (openai-completions or openai-responses), timeoutSeconds, optional envRef (LOCAL_LLM_ prefix on Gateway), and models with id, maxTokens, contextWindow. HTTPS with IP SAN and /v1 is mandatory. No DNS, redirects or user-selected secret references in CK. Before setting egressLocked, redirectsBlocked and testedFromGateway to true enforce network isolation and redirect denial independently on the Gateway path, verify TLS and direct /v1/models from the Gateway network and confirm model capability with approved synthetic tests. Flags are operator attestations, not a firewall. Do not register an endpoint without these controls. No engine-specific autostart, proxy or separate connection timeout. Registering a provider does not approve any of its models.

## Verification

Run python -m pytest -q. Validate OAuth challenge and legacy denial, LAN and external tool schemas, model reads, stable revisions, unchanged jobs and topics, mount modes and signing key. Never run scheduled jobs, submit inference or change a production model to test deployment. Refresh ChatGPT tool discovery after deployment.
