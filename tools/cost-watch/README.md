# ZCode cost watch

`cost_watch.py` is a read-only, Python 3 standard-library watchdog for executor usage in ZCode subagents. It scans child-agent `metadata.json` files under `~/.zcode/cli/agents/`, associates each `childSessionId` with its `model-io-<session>.jsonl` rollout, and reports the fixed architect/main session separately. It prints descriptions, model IDs, token counts, tool uses, durations, and IDs only; it never prints prompts or system prompts.

The default reporting window is the last 6 hours (`--hours`). `--since ISO_TIMESTAMP` sets the window start directly. Thresholds can be changed with these options:

| Rule | Default | Meaning |
| --- | ---: | --- |
| `EXPENSIVE_EXECUTOR` | model must be `GLM-5.3-Flash` | A subagent used another known model. |
| `AGENT_OVER_BUDGET` | 5,000,000 tokens | One subagent exceeds its token limit. |
| `TOTAL_OVER_BUDGET` | 20,000,000 tokens | The known subagent total exceeds its limit. |
| `AGENT_TOO_LONG` | 60 minutes | A subagent's duration exceeds the limit. |
| `STUCK_AGENT` | 60 minutes | A non-terminal subagent is older than the duration limit. |

Metadata does not record the model, so model IDs come from rollout files and may be `unknown` if a rollout is missing. Missing or unreadable counts are shown as `unknown`, never zero; a data issue returns exit code 2. Token totals use per-request `response.usage.totalTokens` when available and are scoped by request completion time. A missing usage count is not synthesized. Metadata duration and tool-use values are reported when present.

Exit codes: 0 means no rule fired, 1 means one or more alerts fired, and 2 means a usage or data error. `--json` emits a machine-readable report. `--alert-file PATH` writes the report only when an alert fires and removes a stale file at that exact path when the run is clean.

Example invocation:

```cron
0 * * * * /usr/bin/python3 -I /path/to/repo/tools/cost-watch/cost_watch.py --hours 6 --alert-file /var/tmp/zcode-cost-alert.txt
```

The line above is an example for the lead to install; this tool does not edit crontabs.
