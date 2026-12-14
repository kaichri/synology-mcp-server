# Telegram forum operations

CK exposes two OAuth tools. Refresh tool discovery after deploying and grant write consent for changes. Both tools are hidden and denied on LAN. Static bearer compatibility remains read-only. General resource reads still work. Direct replacement of `telegram-topics.config` via MCP is blocked so it cannot bypass topic protections.

## Prerequisites

* Use the existing OpenClaw bot. The [v2026.10.8 Telegram adapter](https://github.com/openclaw/openclaw/blob/v2026.10.8/extensions/telegram/src/channel-actions.ts) offers topic creation and editing. Its [Admin HTTP RPC allowlist](https://github.com/openclaw/openclaw/blob/v2026.10.8/extensions/admin-http-rpc/src/methods.ts) lacks the complete lifecycle. CK uses the [official Telegram Bot API](https://core.telegram.org/bots/api#createforumtopic) directly over HTTPS. It never polls updates or changes the webhook.
* Provide that bot's token as a private regular file readable by the CK service account only (0400 or 0600). Set `OPENCLAW_TELEGRAM_BOT_TOKEN_FILE` for a dedicated read-only secret mount. The default `/data/telegram-bot-token` also works on existing installations with a persistent CK data volume. In that case include that secret in the volume backup confidentiality and rotation policy. Provision under separate operator approval through the trusted secret-management process. The standard NAS deploy preserves mount bindings and does not transfer secrets. Never paste a token into MCP, chat, shell arguments or version control. The entire OpenClaw state directory must remain inaccessible to CK.
* Configure one enabled forum group in the registry, exactly one allowed Telegram supergroup in CK (private destinations may coexist), and OpenClaw Telegram group policy `allowlist` with that explicit group and no wildcard. Use the same path for the validated writable resource and `OPENCLAW_TELEGRAM_TOPICS_FILE`. Both `OPENCLAW_ALLOW_WRITE` and `OPENCLAW_ALLOW_RESOURCE_WRITE` must be on for changes. Keep one CK process with persistent writable `/data`.
* Check `openclaw_topics_get` (`mcp:read`). CK compares getMe with the sole configured active account from channels.status, checks getChat for forum identity, then checks getChatMember for administrator status and `can_manage_topics`. If false, edit the existing bot under group administrators and enable only **Manage Topics**. Null means the check was unavailable. Investigate the error before changing permissions. `include_icons=true` fetches permitted custom emoji IDs.
* The Bot API has no full forum listing or per-thread status lookup. Registry names and routing flags are local. Recent OpenClaw Telegram session keys provide a limited window of thread activity. Timestamps for bot-confirmed names and open/closed state record past successful operations. External edits can make both sources stale. Missing rows do not prove absence. No message bodies or full session keys are returned.

## Change workflow

Use `openclaw_topics_update` with `mcp:write`. Supply the operation and stable slug. Preview with `dry_run=true`, review the exact effects with the operator and obtain explicit confirmation. Repeat identical inputs with `dry_run=false`, the returned `plan_id` and `expected_revision`. Tickets expire after ten minutes, are process-local, owner-bound and consumed once. The revision covers the registry, configuration hash, journal and cron job revisions. Replan on drift. Avoid parallel writers outside CK during apply. Telegram, the registry and Cron cannot commit atomically.

| Operation | Inputs and effects |
| --- | --- |
| create | Supply name and optionally icon_id. CK captures the returned message_thread_id, stores it durably, writes the registry with backup and revision check, re-reads both resource and routing view and checks the OpenClaw config hash before any cron step. |
| rename | Supply the new name. Keeps slug, thread ID and sessions. |
| close / reopen | For active delivery, show the affected job list and require additional explicit approval with confirm_active=true on close. The jobs and schedules remain unchanged. |
| register | Register a verified existing thread_id and name locally. The API cannot verify an arbitrary thread's name. |
| unregister | Remove only an unused local entry. Delivery, failure alerts, failure destinations and pending assignments block removal. No Telegram deletion method exists in CK. |
| assign | Supply job_ids. Moves an existing forum delivery. Silent jobs stay locally pending until activate_delivery=true. |
| unassign | Supply job_ids and their current slug. Clear the primary delivery address and disable delivery or remove a pending association. |

General, system, heartbeat-linked and configuration-bound threads are protected. CK cannot redirect a private or foreign destination through the forum workflow. Activation of delivery and starting a disabled schedule require separate explicit choices. Show the previous and proposed states, especially for jobs with wildcard tool access.

For a combined creation, include job_ids and the desired activation flags in the create preview. With create or assign, a new isolated job can instead be supplied as new_job containing name, schedule, agentTurn payload and agent_id. Use enable_jobs=true only together with activate_delivery=true and only when starting the schedule is authorized. The existing cron validators and declaration-key mechanism apply. No test message is sent.

## Recovery

1. After timeout or partial success, read inventory, completed steps and affected job revisions before any new plan. Check the persistent `/data/forum-*.json` journal through inventory. Preserve it across restarts and rollbacks. No automatic retries or destructive compensation.
2. With a recorded created ID, preview create with the original slug and name and omit icon_id. Check that telegramWrite is false. A pending rename resumes similarly. A matching registry entry left by an interrupted verification can be verified again. A name mismatch requires manual verification and explicit registration of the returned ID.
3. For an unknown creation, the original slug and normalized name remain reserved. Verify the actual thread and look for recent activity in that thread after the failed request. Only register with that slug, name and a verified observed ID after a fresh review. Session activity alone does not establish a name. If evidence is insufficient, keep the reservation and investigate. Do not retry under a different name.
4. If registration succeeded but cron work failed, inspect the stored job or declaration and assign only missing links. A job may have been committed even on timeout. A server rejection before creation, a transport error and an incomplete local commit have distinct outcomes.
5. The NAS cold backup covers CK and Worker data volumes. Preserve the external config directory separately. The resource writer also keeps per-change backups if configured. Container rollback requires a separate plan and does not roll back Telegram, the registry, OAuth revocations or job changes.
