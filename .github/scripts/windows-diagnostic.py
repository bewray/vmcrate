"""Partial Windows diagnostic; inventory actual libtest executables from Cargo."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path("windows-diagnostic")
PLAN = ROOT / "plan.json"
TAINT = ROOT / "possible-descendants.json"
KIND = ("lib", "bin", "test")
JOURNAL_TARGET = "windows_journal_directory_probe"
JOURNAL_PROBE = "journal_directory_open_and_flush_are_distinct_observations"
INTEGRATION = {
    "hidden_worker", "operation_locks", "run", "runs", "tui_background", "workspace",
    JOURNAL_TARGET, "windows_directory_identity", "windows_mount_admission",
}
BROKER_NOT_RUN = "sandbox_broker::provider_transport_tests::"
OUTCOME = re.compile(r"^test ([A-Za-z0-9_:]+) \.\.\. (ok|FAILED)$", re.M)
TEST = re.compile(r"^(\S+): test$", re.M)
TOTAL = re.compile(r"^(\d+) tests?, \d+ benchmarks?$", re.M)
RESULT = re.compile(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"\d+ measured; (\d+) filtered out;",
    re.M,
)


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def say(message):
    print(message, flush=True)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(message + "\n")


def invoke(executable, arguments, stem, limit):
    out = ROOT / f"{stem}.stdout.log"
    err = ROOT / f"{stem}.stderr.log"
    started = time.monotonic()
    timed_out = False
    exit_code = None
    try:
        with out.open("wb") as stdout, err.open("wb") as stderr:
            # Only this owned test executable is stopped on timeout. Files
            # instead of pipes avoid waiting on handles inherited by fixtures.
            result = subprocess.run(
                [executable, *arguments], stdout=stdout, stderr=stderr,
                timeout=limit, check=False,
            )
            exit_code = result.returncode
    except subprocess.TimeoutExpired:
        timed_out = True
    except OSError as error:
        with err.open("a", encoding="utf-8") as stderr:
            stderr.write(f"\nCannot execute test harness: {error}\n")
    elapsed = round(time.monotonic() - started, 3)
    output = out.read_text(encoding="utf-8", errors="replace")
    print(f"\n=== {stem} (exit={exit_code}, timeout={timed_out}, {elapsed}s) ===", flush=True)
    print(output, end="", flush=True)
    print(err.read_text(encoding="utf-8", errors="replace"), end="", file=sys.stderr, flush=True)
    return output, {"exit": exit_code, "timeout": timed_out, "seconds": elapsed}


def list_tests(executable, stem, ignored=False):
    args = ["--list", "--ignored"] if ignored else ["--list"]
    output, process = invoke(executable, args, stem, 10)
    tests = TEST.findall(output)
    totals = TOTAL.findall(output)
    # An empty harness is valid only if it reports its explicit zero total.
    if process["exit"] != 0 or len(totals) != 1 or int(totals[0]) != len(tests):
        raise ValueError(f"incomplete {stem} inventory; inspect raw logs")
    if len(tests) != len(set(tests)):
        raise ValueError(f"duplicate names inside {stem}")
    return tests


def inventory():
    artifacts = {}
    for line in (ROOT / "artifacts.jsonl").read_text(encoding="utf-8-sig").splitlines():
        event = json.loads(line)
        if event.get("reason") != "compiler-artifact":
            continue
        executable = event.get("executable")
        if not executable or not event.get("profile", {}).get("test"):
            continue
        target = event["target"]
        kinds = set(target["kind"]).intersection(KIND)
        if len(kinds) != 1:
            raise ValueError(f"unclassified Cargo test artifact: {target['kind']}")
        kind, = kinds
        key = (kind, target["name"])
        if artifacts.setdefault(key, executable) != executable:
            raise ValueError(f"ambiguous executable for {key}")
    repo_targets = {entry.stem for entry in Path("tests").glob("*.rs")}
    found_targets = {name for kind, name in artifacts if kind == "test"}
    if repo_targets != found_targets or not INTEGRATION.issubset(found_targets):
        raise ValueError(f"incomplete Cargo integration inventory: {repo_targets ^ found_targets}")
    if not {("lib", "vmcrate"), ("bin", "vmcrate")}.issubset(artifacts):
        raise ValueError("vmcrate library or binary test harness is missing")

    targets = []
    scopes = []
    for i, ((kind, name), executable) in enumerate(sorted(artifacts.items())):
        prefix = f"target-{i:02d}"
        all_tests = list_tests(executable, f"{prefix}-list")
        ignored = set(list_tests(executable, f"{prefix}-ignored", ignored=True))
        if not ignored.issubset(all_tests):
            raise ValueError(f"ignored inventory inconsistent for {prefix}")
        excluded = {}
        for test in all_tests:
            if test in ignored:
                excluded[test] = "ignored in source"
            elif kind == "test" and name not in INTEGRATION:
                excluded[test] = "integration target outside this diagnostic"
            elif test.startswith(BROKER_NOT_RUN):
                excluded[test] = "provider fixture awaiting a bounded Windows-safe port"
        selected = sorted(set(all_tests) - excluded.keys())
        if kind == "test" and name == JOURNAL_TARGET and selected != [JOURNAL_PROBE]:
            raise ValueError("expected exactly one selected Windows journal probe")
        targets.append({
            "kind": kind, "name": name, "executable": executable,
            "inventory": all_tests, "ignored": sorted(ignored), "not_run": excluded,
        })
        for offset in range(0, len(selected), 40):
            scopes.append({
                "id": f"{kind}-{i:02d}-{offset // 40:02d}", "kind": kind, "target": name,
                "executable": executable, "tests": selected[offset:offset + 40],
                "target_count": len(all_tests),
            })
    write_json(PLAN, {"targets": targets, "scopes": scopes})
    say(f"Partial diagnostic inventory: {len(targets)} native harnesses, {len(scopes)} planned groups.")


def test_outcomes(output, tests):
    """Accept exactly one result for every planned test, before captured output."""
    header = re.split(r"^(?:failures:|successes:|test result:)", output, maxsplit=1, flags=re.M)[0]
    rows = OUTCOME.findall(header)
    if len(rows) != len(tests) or {name for name, _ in rows} != set(tests):
        return None
    return dict(rows)


def execute(kind):
    if TAINT.exists():
        say("This runner may still have fixture descendants; no further tests will start.")
        return 1
    scopes = [scope for scope in json.loads(PLAN.read_text())["scopes"] if scope["kind"] == kind]
    failed_scope = False
    for scope in scopes:
        tests = scope["tests"]
        arguments = ["--exact", "--test-threads=1"]
        # Only the single diagnostic emits a successful test's payload.
        # Its stdout is recorded by invoke() just like every other raw log.
        if kind == "test" and scope["target"] == JOURNAL_TARGET and tests == [JOURNAL_PROBE]:
            arguments.append("--show-output")
        output, process = invoke(
            scope["executable"], [*arguments, *tests], scope["id"], 75
        )
        matches = RESULT.findall(output)
        outcomes = test_outcomes(output, tests)
        observed = {"passed": None, "failed": None, "ignored": None, "filtered": None}
        status = "timeout" if process["timeout"] else "incomplete"
        if len(matches) == 1:
            result, *counts = matches[0]
            observed = dict(zip(observed, map(int, counts)))
            passed, failed, ignored, filtered = observed.values()
            consistent = (
                passed + failed == len(tests) and ignored == 0
                and filtered == scope["target_count"] - len(tests)
                and outcomes is not None
                and sum(value == "FAILED" for value in outcomes.values()) == failed
            )
            if not process["timeout"] and consistent and process["exit"] == 0 and result == "ok" and failed == 0:
                status = "pass"
            elif not process["timeout"] and consistent and process["exit"] == 101 and result == "FAILED" and failed:
                status = "fail"
        write_json(ROOT / f"receipt-{scope['id']}.json", {
            "status": status, "planned": len(tests), "observed": observed, **process,
            "failed_tests": (sorted(name for name, value in outcomes.items() if value == "FAILED")
                             if status in ("pass", "fail") else None),
        })
        if status in ("timeout", "incomplete"):
            # We can reap the owned harness, not certify the state of its
            # descendants. Do not start another harness on this runner.
            write_json(TAINT, {"scope": scope["id"], "status": status})
            say(f"{scope['id']}: {status}; later native groups and docs will not run.")
            return 1
        failed_scope |= status != "pass"
    # Emit this only after every selected scope for this stage finished
    # normally; an outer CI timeout or crash therefore also prevents later
    # stages. A completed assertion failure stays red but lets others run.
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write("safe_to_continue=true\n")
    # If no tests were selected for this kind, report() shows the explicit
    # zero/not-run inventory; the absence of a scope does not count as a pass.
    return int(failed_scope)


def report():
    say("## Windows partial diagnostic (no live VM, no Hyper-V)")
    if not PLAN.exists():
        say("No validated inventory; all diagnostic tests are NOT RUN or unverified.")
        return 1
    plan = json.loads(PLAN.read_text())
    taint = json.loads(TAINT.read_text()) if TAINT.exists() else None
    if taint:
        say(f"Stopped after {taint['scope']} ({taint['status']}). "
            "Descendant cleanup was not verified; later tests were not run.")
    say("| Target | Listed | Source ignored | Not selected |")
    say("|---|---:|---:|---:|")
    for target in plan["targets"]:
        counts = [len(target[key]) for key in ("inventory", "ignored", "not_run")]
        total, ignored, excluded = counts
        say(f"| {target['kind']}/{target['name']} | {total} | {ignored} | {excluded-ignored} |")
    say("")
    say("The zero-test harnesses and omitted tests are not execution. "
        "Exclusion reasons are listed in plan.json; raw stdout/stderr are attached.")
    say("")
    say("| Group | Planned | Result | Passed | Failed | Ignored |")
    say("|---|---:|---|---:|---:|---:|")
    unhealthy = bool(taint) or not plan["scopes"]
    failed_tests = []
    for scope in plan["scopes"]:
        path = ROOT / f"receipt-{scope['id']}.json"
        not_run = "not_run (tainted)" if taint else "not_run"
        receipt = json.loads(path.read_text()) if path.exists() else {"status": not_run}
        status = receipt["status"]
        numbers = receipt.get("observed", {})
        counts = [str(numbers.get(name, None)) for name in ("passed", "failed", "ignored")]
        planned = len(scope["tests"])
        healthy_receipt = (
            status == "pass" and receipt.get("planned") == planned
            and receipt.get("exit") == 0 and receipt.get("timeout") is False
            and receipt.get("failed_tests") == []
            and numbers == {
                "passed": planned, "failed": 0, "ignored": 0,
                "filtered": scope["target_count"] - planned,
            }
        )
        names = receipt.get("failed_tests")
        valid_failed_receipt = (
            status == "fail" and receipt.get("planned") == planned
            and receipt.get("exit") == 101 and receipt.get("timeout") is False
            and isinstance(names, list) and 0 < len(names) <= planned
            and numbers == {
                "passed": planned - len(names), "failed": len(names), "ignored": 0,
                "filtered": scope["target_count"] - planned,
            }
            and all(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_:]+", name)
                    and name in scope["tests"] for name in names)
            and len(set(names)) == len(names)
        )
        valid_receipt = healthy_receipt or valid_failed_receipt
        displayed_status = "incomplete" if status in ("pass", "fail") and not valid_receipt else status
        say(f"| {scope['id']} ({scope['target']}) | {planned} | {displayed_status} | "
            + " | ".join("—" if n == "None" else n for n in counts) + " |")
        unhealthy |= not healthy_receipt
        if valid_failed_receipt:
            failed_tests.extend({"group": scope["id"], "test": name} for name in sorted(names))
    write_json(ROOT / "failed-tests.json", failed_tests)
    if failed_tests:
        say("")
        say("### Confirmed failed tests (names only)")
        for failure in failed_tests:
            say(f"- {failure['group']}: `{failure['test']}`")
    doc_path = ROOT / "doc-receipt.json"
    if not doc_path.exists():
        say("Doc tests: NOT RUN (runner may be tainted)." if taint
            else "Doc tests: NOT RUN or no completed receipt.")
        unhealthy = True
    else:
        doc = json.loads(doc_path.read_text(encoding="utf-8-sig"))
        say("")
        say(f"Doc tests: exit {doc['exit']}; reported results: {len(doc['results'])}.")
        unhealthy |= doc["exit"] != 0 or not doc["results"]
    return int(unhealthy)


if __name__ == "__main__":
    action = sys.argv[1]
    sys.exit(inventory() if action == "inventory" else report() if action == "report" else execute(action))
