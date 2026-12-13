# Agent action policy

`vmcrate run --policy FILE` accepts a JSON policy with schema version 1. Policies default to deny, and the rules array must be non-empty.

```json
{
  "schema_version": 1,
  "default": "deny",
  "rules": [
    { "action": "http", "decision": "allow", "host": "api.openai.com", "method": "POST", "path_prefix": "/v1/responses" }
  ]
}
```

Supported rule actions are `http` (`host`, optional uppercase `method`, optional slash-prefixed `path_prefix`) and `network` (`host`, `port` from 1 through 65535). Hosts must be canonical lowercase hostnames without a scheme, path, wildcard, or trailing dot. Unknown fields, actions, and decisions are rejected. File, command, and MCP decisions can be represented as declared-only rules for future compatibility; `run` rejects a policy containing them because guest-side file/command/MCP enforcement is not implemented yet. `network` rules parse but `run` rejects them because network policy rules are not wired yet; use host policy grants or HTTP rules. Only HTTP provider-route rules are accepted for a run.

The evaluator uses deny by default. Specificity is the number of supplied HTTP method/path constraints, then the longer path prefix; a more specific matching rule takes precedence. At the same specificity, any explicit deny overrides allow. If there is no deny tie, the last matching rule wins.

| Action | Classification in this slice | Enforcement |
|---|---|---|
| HTTP host/method/path | Host-enforced | The host checks the fixed provider request route before creating a VM. |
| Network host/port | Not enforced | Parsed for forward compatibility; rejected for `run`. Network grants remain governed by existing `vmcrate policy` commands. |
| File | Declared-only | No guest file access enforcement. |
| Command | Declared-only | No guest command enforcement. |
| MCP | Declared-only | No MCP enforcement. |

This is a narrow host route check, not Dogwood parity. The broker forwards TLS traffic without inspecting encrypted request content, so TLS opacity limits visibility to the configured provider route. A guest root user can bypass guest-side controls; this slice adds no such controls. It does not inspect arbitrary guest HTTP requests, filter network grants, or enforce MCP, file, or command policy.

`run --plan --json` includes the policy file path, canonical SHA-256 hash, rule count, and enforcement summary. It does not include policy contents, credentials, or secrets.
