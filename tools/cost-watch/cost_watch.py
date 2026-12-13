#!/usr/bin/env python3
"""Read-only ZCode executor spending watchdog (Python standard library only)."""
import argparse
import datetime as dt
import json
import os
from pathlib import Path
import sys
import tempfile

AGENTS_ROOT = Path.home() / ".zcode/cli/agents"
ROLLOUT_ROOT = Path.home() / ".zcode/cli/rollout"
MAIN_SESSION = "sess_671f3127-b5fb-4cf6-a353-bc75cfa4ad3c"
EXPECTED_MODEL = "GLM-5.3-Flash"
TERMINAL = {"completed", "failed", "cancelled", "canceled", "terminated", "stopped"}


def parse_time(value):
    if not isinstance(value, str):
        return None
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(dt.timezone.utc)
    except (ValueError, OverflowError):
        return None


def iso(value):
    return value.isoformat().replace("+00:00", "Z") if value else None


def number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0 else None


def read_rollout(session_id, start, end):
    """Return model IDs, token total, and request count; never read/emit prompt text."""
    path = ROLLOUT_ROOT / ("model-io-" + session_id + ".jsonl")
    models, token_total, requests, token_unknown = set(), 0, 0, False
    if not path.is_file():
        return {"models": [], "tokens": None, "requests": 0, "error": "rollout missing"}
    try:
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                except (ValueError, TypeError):
                    token_unknown = True
                    continue
                when = parse_time(row.get("completedAt"))
                if not when or when < start or when > end:
                    continue
                requests += 1
                model_id = row.get("model", {}).get("modelId") if isinstance(row.get("model"), dict) else None
                if isinstance(model_id, str) and model_id:
                    models.add(model_id)
                usage = row.get("response", {}).get("usage") if isinstance(row.get("response"), dict) else None
                count = number(usage.get("totalTokens")) if isinstance(usage, dict) else None
                if count is None:
                    token_unknown = True
                else:
                    token_total += count
    except OSError as exc:
        return {"models": [], "tokens": None, "requests": 0, "error": "rollout unreadable: " + str(exc)}
    return {"models": sorted(models), "tokens": None if token_unknown else token_total,
            "requests": requests, "error": None}


def collect(start, end, agents_root=None, rollout_root=None):
    global AGENTS_ROOT, ROLLOUT_ROOT
    old_a, old_r = AGENTS_ROOT, ROLLOUT_ROOT
    if agents_root is not None:
        AGENTS_ROOT = Path(agents_root)
    if rollout_root is not None:
        ROLLOUT_ROOT = Path(rollout_root)
    agents, errors = [], []
    try:
        try:
            parents = list(AGENTS_ROOT.iterdir())
        except OSError as exc:
            return [], ["agents directory unreadable: " + str(exc)]
        for parent in parents:
            if not parent.is_dir():
                continue
            try:
                children = list(parent.iterdir())
            except OSError as exc:
                errors.append("unknown: cannot read " + str(parent) + ": " + str(exc))
                continue
            for child in children:
                if not child.is_dir():
                    continue
                meta_path = child / "metadata.json"
                try:
                    meta = json.loads(meta_path.read_text(encoding="utf-8"))
                except (OSError, ValueError) as exc:
                    errors.append("unknown: metadata " + str(meta_path) + " unreadable: " + str(exc))
                    continue
                if not isinstance(meta, dict):
                    errors.append("unknown: metadata fields in " + str(meta_path))
                    continue
                created, completed = parse_time(meta.get("createdAt")), parse_time(meta.get("completedAt"))
                activity_start = created
                activity_end = completed or end
                if not created:
                    errors.append("unknown: createdAt for " + str(meta.get("agentId", child.name)))
                if not activity_start or activity_end < start or activity_start > end:
                    continue
                sid = meta.get("childSessionId")
                rollout = read_rollout(sid, start, end) if isinstance(sid, str) and sid else {
                    "models": [], "tokens": None, "requests": 0, "error": "childSessionId unknown"}
                if rollout["error"]:
                    errors.append("unknown: " + str(meta.get("agentId", child.name)) + ": " + rollout["error"])
                status = meta.get("status") if isinstance(meta.get("status"), str) else None
                duration = number(meta.get("totalDurationMs"))
                if duration is None and created and completed:
                    duration = max(0, (completed - created).total_seconds() * 1000)
                tokens = number(meta.get("totalTokens"))
                if tokens is None:
                    tokens = number((meta.get("usage") or {}).get("totalTokens")) if isinstance(meta.get("usage"), dict) else None
                # Rollout totals are scoped by request completion time; metadata totals are lifetime totals.
                # Prefer scoped rollout counts when present; otherwise report metadata if agent activity is in scope.
                if rollout["tokens"] is not None and rollout["requests"]:
                    tokens = rollout["tokens"]
                tools = number(meta.get("totalToolUseCount"))
                agent_id = meta.get("agentId") if isinstance(meta.get("agentId"), str) else child.name
                agents.append({"agentId": agent_id, "description": meta.get("description") if isinstance(meta.get("description"), str) else None,
                               "status": status, "createdAt": iso(created), "completedAt": iso(completed),
                               "tokens": tokens, "toolUses": tools,
                               "durationMs": duration, "models": rollout["models"], "requests": rollout["requests"]})
        return agents, errors
    finally:
        AGENTS_ROOT, ROLLOUT_ROOT = old_a, old_r


def report(start, end, agents, errors, max_agent, max_total, max_duration):
    scoped = [a for a in agents if a["createdAt"] and parse_time(a["createdAt"]) <= end and
              (not a["completedAt"] or parse_time(a["completedAt"]) >= start)]
    rules = []
    for a in scoped:
        if any(m != EXPECTED_MODEL for m in a["models"]):
            rules.append({"rule": "EXPENSIVE_EXECUTOR", "agentId": a["agentId"], "models": a["models"]})
        if a["tokens"] is not None and a["tokens"] > max_agent:
            rules.append({"rule": "AGENT_OVER_BUDGET", "agentId": a["agentId"], "tokens": a["tokens"], "limit": max_agent})
        if a["durationMs"] is not None and a["durationMs"] > max_duration * 60000:
            rules.append({"rule": "AGENT_TOO_LONG", "agentId": a["agentId"], "durationMs": a["durationMs"], "limitMinutes": max_duration})
        created = parse_time(a["createdAt"])
        if a["status"] and a["status"].lower() not in TERMINAL and created and (end-created).total_seconds() > max_duration*60:
            rules.append({"rule": "STUCK_AGENT", "agentId": a["agentId"], "status": a["status"]})
    known_tokens = [a["tokens"] for a in scoped]
    total = sum(known_tokens) if all(v is not None for v in known_tokens) else None
    if total is not None and total > max_total:
        rules.append({"rule": "TOTAL_OVER_BUDGET", "tokens": total, "limit": max_total})
    return scoped, total, rules


def human(start, end, scoped, total, rules, errors, main):
    lines = ["ZCode cost watch: " + iso(start) + " to " + iso(end), "",
             "SUBAGENTS (tokens descending)", "Description | Model(s) | Tokens | Tool uses | Duration"]
    for a in sorted(scoped, key=lambda x: x["tokens"] if x["tokens"] is not None else -1, reverse=True):
        desc = a["description"] or "unknown"
        if len(desc) > 48: desc = desc[:45] + "..."
        models = ",".join(a["models"]) if a["models"] else "unknown"
        tokens = str(a["tokens"]) if a["tokens"] is not None else "unknown"
        tools = str(a["toolUses"]) if a["toolUses"] is not None else "unknown"
        duration = ("%.1f min" % (a["durationMs"]/60000)) if a["durationMs"] is not None else "unknown"
        lines.append("%s | %s | %s | %s | %s" % (desc, models, tokens, tools, duration))
    lines += ["", "Subagent total tokens: " + (str(total) if total is not None else "unknown"),
              "MAIN SESSION " + MAIN_SESSION + ": models=" + (", ".join(main["models"]) or "unknown") +
              ", tokens=" + (str(main["tokens"]) if main["tokens"] is not None else "unknown") +
              ", requests=" + str(main["requests"])]
    if rules:
        lines += ["", "ALERTS"] + [json.dumps(r, sort_keys=True) for r in rules]
    else:
        lines += ["", "No alert rules fired."]
    if errors:
        lines += ["", "DATA ISSUES"] + errors
    return "\n".join(lines) + "\n"


def self_test():
    now = dt.datetime(2026, 1, 1, 12, tzinfo=dt.timezone.utc)
    with tempfile.TemporaryDirectory() as td:
        root = Path(td); agents_root = root / "agents"; rollout_root = root / "rollout"
        parent = agents_root / "sess_parent"; parent.mkdir(parents=True); rollout_root.mkdir()
        def add(agent, status="completed", minutes=1, tokens=100, model=EXPECTED_MODEL):
            folder = parent / agent; folder.mkdir()
            created = now - dt.timedelta(minutes=minutes)
            meta = {"agentId": agent, "description": agent, "status": status,
                    "createdAt": iso(created), "completedAt": None if status == "running" else iso(now),
                    "totalDurationMs": minutes*60000, "totalTokens": tokens,
                    "totalToolUseCount": 2, "childSessionId": "child_"+agent}
            (folder / "metadata.json").write_text(json.dumps(meta))
            if model is not None:
                (rollout_root / ("model-io-child_"+agent+".jsonl")).write_text(json.dumps({
                    "completedAt": iso(now), "model": {"modelId": model}, "response": {"usage": {"totalTokens": tokens}}})+"\n")
        # Individual positive cases for all five named rules.
        add("expensive", model="GLM-5.3")
        add("agent_budget", tokens=101)
        add("total_a", tokens=60); add("total_b", tokens=60)
        add("long", minutes=61)
        add("stuck", status="running", minutes=61)
        rows, errs = collect(now-dt.timedelta(hours=3), now, agents_root, rollout_root)
        _, total, fired = report(now-dt.timedelta(hours=3), now, rows, errs, 100, 200, 60)
        names = {r["rule"] for r in fired}
        assert {"EXPENSIVE_EXECUTOR", "AGENT_OVER_BUDGET", "TOTAL_OVER_BUDGET", "AGENT_TOO_LONG", "STUCK_AGENT"} <= names, names
        # Clean case verifies no false positives, including expected executor model and values at/below thresholds.
        clean_a = [{"agentId":"clean", "models":[EXPECTED_MODEL], "tokens":100, "durationMs":60000,
                    "createdAt":iso(now-dt.timedelta(minutes=1)), "completedAt":iso(now), "status":"completed"}]
        assert report(now-dt.timedelta(hours=1), now, clean_a, [], 100, 100, 60)[2] == []
        print("SELF-TEST PASS: all five alert rules fire; clean case stays clean")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hours", type=float, default=6)
    parser.add_argument("--since", help="ISO timestamp; overrides --hours")
    parser.add_argument("--max-agent-tokens", type=int, default=5_000_000)
    parser.add_argument("--max-total-tokens", type=int, default=20_000_000)
    parser.add_argument("--max-duration-min", type=float, default=60)
    parser.add_argument("--alert-file")
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        self_test(); return 0
    if args.hours <= 0 or args.max_agent_tokens < 0 or args.max_total_tokens < 0 or args.max_duration_min <= 0:
        parser.error("hours and duration must be positive; token limits must be nonnegative")
    end = dt.datetime.now(dt.timezone.utc)
    start = parse_time(args.since) if args.since else end-dt.timedelta(hours=args.hours)
    if not start or start > end:
        parser.error("--since must be a valid ISO timestamp no later than now")
    agents, errors = collect(start, end)
    scoped, total, rules = report(start, end, agents, errors, args.max_agent_tokens, args.max_total_tokens, args.max_duration_min)
    main_data = read_rollout(MAIN_SESSION, start, end)
    if main_data["error"]: errors.append("unknown: MAIN session: " + main_data["error"])
    text = human(start, end, scoped, total, rules, errors, main_data)
    if args.as_json:
        output = {"window":{"since":iso(start),"until":iso(end)}, "subagents":sorted(scoped,key=lambda a:a["tokens"] if a["tokens"] is not None else -1,reverse=True),
                  "subagentTotalTokens":total, "mainSession":{"sessionId":MAIN_SESSION, **main_data}, "alerts":rules, "dataIssues":errors}
        text = json.dumps(output, indent=2, sort_keys=True) + "\n"
    sys.stdout.write(text)
    if args.alert_file:
        target = Path(args.alert_file)
        try:
            if rules:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding="utf-8")
            elif target.is_file() or target.is_symlink():
                target.unlink()
        except OSError as exc:
            print("alert-file error: " + str(exc), file=sys.stderr)
            return 2
    return 2 if errors else (1 if rules else 0)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
