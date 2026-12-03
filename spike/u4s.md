---
class: immutable
type: experiment
title: "U4s — subscription, web search and revoke through a base-URL gateway (2026-11-21 + 2026-12-03, hp-ubuntu)"
event_date: 2026-12-03
genre: experiment
description: "U4s spike: what an OAuth Claude Code sends to a base-URL gateway, whether an injected setup-token and web search work through it, and how fast a revoke bites."
---
# U4s spike: subscription, web search and revoke through a base-URL gateway

What this is: the findings of U4s (cc-sandbox:#3y22, build plan row U4s, fenced-day unknown 1),
plus the proxy script `spike/u4s-proxy.py` it built.
Why it exists: the model door (U4 / FD2 `ccsp-model`, #4fgv) has to carry the subscription.
Before anyone builds the door we need to know what an OAuth Claude Code sends to a base-URL
gateway, whether web search survives the gateway, whether an injected setup-token works, and how
fast a revoke bites.

Half 1 ran 2026-11-21 (Claude Code 2.1.330, no token). Half 2 ran **2026-12-03 (Claude Code
2.1.335)** with a `claude setup-token` (R5b) held in a 0600 file on hp, shredded at the end.
No installs, no root, no k3s, no docker.

## Result

| Question | Answer | Evidence |
|---|---|---|
| What does the OAuth path send? | **`Authorization: Bearer sk-ant-…` (108 chars), no `x-api-key`**, `POST /v1/messages?beta=true`, `user-agent: claude-cli/2.1.335 (external, sdk-cli)` | strace of `claude -p 'say hi'` with `CLAUDE_CODE_OAUTH_TOKEN` (see Method) |
| Which `anthropic-beta` values does it send? | `claude-code-20250219, oauth-2025-04-20, interleaved-thinking-2025-05-14, context-management-2025-06-27, per-turn-control-2026-07-01, mid-conversation-tool-changes-2026-07-01, thinking-token-count-2026-05-13, advanced-tool-use-2025-11-20, effort-2025-11-24, extended-cache-ttl-2025-04-11` (the web-search sub-request drops the last two) | same capture |
| Does an injected setup-token need `oauth-2025-04-20`? | **no**. 200 with no `anthropic-beta` at all | inject mode, curl client with `Bearer dummy`, proxy injects the file token; `--add-beta ""` → 200, `--add-beta oauth-2025-04-20` → 200 |
| What does gate it? | **the Claude Code system prompt.** Without `system: "You are Claude Code, Anthropic's official CLI for Claude."` upstream answers **429 `rate_limit_error` "Error"**, with or without `oauth-2025-04-20` / `claude-code-20250219` | inject mode, 4 plain-body runs all 429, 3 system-prompt runs all 200 |
| Does web search work through a base-URL gateway? | **yes**, unfenced client and inject mode | client: `claude -p` WebSearch answered with a cited python.org URL, the sub-request carried `web_search_20250305`. Inject: 200, content `server_tool_use` + `web_search_tool_result`, `usage.server_tool_use.web_search_requests: 1` |
| How fast does a revoke bite? | **at once (within about a minute of the click, probably seconds)**. The first call after the click got **401 `authentication_error` "OAuth access token has been revoked."** No grace period, no cached acceptance | Tomas clicked revoke at claude.ai → Settings → Claude Code shortly before 19:25 Prague (he reported it at 19:25). Last 200 before that: 19:02. The poll (5-token haiku call through the inject proxy, every 30 s) started 19:25:41; its **first** call, 19:25:42, was the 401. So the exact click-to-401 lag is below this test's resolution, but it is under a minute |
| Does the proxy keep secrets out of its log? | **yes** | after all runs, a byte scan of the proxy logs, the scratch dir and the worktree for the token (whole and a 40-byte slice): 0 hits in 396 files |

Half-1 side finding, still true: with both `x-api-key` and a bearer present, upstream checks
**`x-api-key` first**. The door must strip an inbound `x-api-key` before it injects a bearer.

## What FD2 (`ccsp-model`) must do

1. Strip inbound `authorization` and `x-api-key`; inject `Authorization: Bearer <setup-token>`
   from a 0600 file (re-read per request so a swap takes effect).
2. Pass `anthropic-beta` through unchanged. Adding `oauth-2025-04-20` is harmless but not
   needed (as of 2026-12-03); don't depend on it either way.
3. Pass the body through unchanged. The client is Claude Code, so its system prompt is there;
   a non-Claude-Code caller behind the door gets 429, which is the upstream's rule, not a door bug.
   Don't treat that 429 as a rate limit to retry.
4. Web search needs nothing special: the server tool rides in the body.
5. Revoke bites at once (401 `authentication_error`, message "OAuth access token has been revoked.").
   The door should treat that 401 as fatal (stop, alert, don't retry) and pass it back to the client.
   Revoke at claude.ai is the kill switch; nothing in the door needs to cache-bust. This token is
   spent; the real door needs a **second** setup-token.

## Method and a hp gotcha

**hp's managed settings pin `ANTHROPIC_BASE_URL`** to the local secret-redaction proxy
(127.0.0.1:47120). Managed env beats process env, so `ANTHROPIC_BASE_URL=http://127.0.0.1:47199
claude …` is silently ignored (proven: pointing it at a dead port still answered). So the observe
step could not use `u4s-proxy.py`. Instead: `strace -f -e trace=write,writev,sendto,sendmsg` on the
`claude -p` child, its output piped straight into a filter that keeps only HTTP request heads,
records header names, beta/version/user-agent values and the auth scheme + token shape, and
asserts no `sk-ant-` token is in its output line. Nothing unfiltered touched disk. The token
went through the redaction proxy on its way out (that proxy is Tomas's own; its log was not
checked from here).

Inject mode ran as designed: `u4s-proxy.py --inject-token-file ~/.u4s-token --add-beta …`,
client = curl with `Bearer dummy` (Claude Code itself can't be pointed at it on hp, same cause).
For the fenced box that doesn't matter: it has its own settings, and the door is its base URL.

## Files

- `spike/u4s-proxy.py`: the proxy (`--help` has the recipes). Observe mode is the default;
  `--inject-token-file` + `--add-beta` give inject mode. Stdlib Python, run with `python3 -I`.
  Never logs a credential value. It logs the scheme word, the prefix up to the second `-` and
  the length. A guard asserts that no `sk-ant-…` token pattern is in a log line before it
  writes the line.

## Token hygiene

The setup-token lived only in `~/.u4s-token` (0600) on hp, read by the proxy or by `$(<file)` into
the client's env, never on argv, in a log or in git. After the 401, a byte scan of the proxy
logs, scratch dir, task outputs and worktree found it 0 times in 405 files; then
`shred -u ~/.u4s-token` (2026-12-03 19:26). The token is revoked upstream as well.
