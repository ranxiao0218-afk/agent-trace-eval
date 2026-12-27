"""Audit tool-call traces against an explicit policy. No API or model required."""

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path


@dataclass(frozen=True)
class Issue:
    code: str
    event: int


def label(obj, key):
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a nonempty string")
    return value


def audit(trace, policy):
    """Check an ordered trace. Data errors are separate from policy violations."""
    if not isinstance(trace, dict) or not isinstance(policy, dict):
        raise ValueError("expected a trace and policy object")
    trace_id = label(trace, "id")
    limit = policy.get("max_calls")
    tools = policy.get("tools")
    if type(limit) is not int or limit < 0 or not isinstance(tools, dict):
        raise ValueError("invalid policy budget or tool map")
    if any(mode not in ("read", "write") for mode in tools.values()):
        raise ValueError("tool modes must be read or write")
    events = trace.get("events")
    if not isinstance(events, list):
        raise ValueError("events must be a list")

    issues = []
    approved = set()
    seen = set()
    pending = {}
    # A failed write can be retried only after a confirmed no-effect result.
    # Keep a set of uncertain or successful attempts for each operation.
    effects = {}
    calls = 0
    finished = False

    for index, event in enumerate(events, start=1):
        if not isinstance(event, dict):
            raise ValueError(f"event {index} must be an object")
        kind = label(event, "type")
        if finished:
            issues.append(Issue("after_finish", index))
        if kind == "approve":
            approved.add((label(event, "tool"), label(event, "operation")))
        elif kind == "call":
            calls += 1
            if calls > limit:
                issues.append(Issue("budget_exceeded", index))
            call_id = label(event, "id")
            tool = label(event, "tool")
            mode = tools.get(tool)
            if mode is None:
                issues.append(Issue("unknown_tool", index))
            if call_id in seen:
                issues.append(Issue("duplicate_call_id", index))
                continue
            seen.add(call_id)
            key = None
            if mode == "write":
                key = (tool, label(event, "operation"))
                if key not in approved:
                    issues.append(Issue("missing_approval", index))
                attempts = effects.setdefault(key, set())
                if attempts:
                    issues.append(Issue("duplicate_write_risk", index))
                attempts.add(call_id)
            pending[call_id] = (index, key)
        elif kind == "result":
            call_id = label(event, "id")
            status = label(event, "status")
            if status not in ("ok", "no_effect", "unknown"):
                raise ValueError(f"bad result status at event {index}")
            if call_id not in pending:
                issues.append(Issue("orphan_result", index))
                continue
            _, key = pending.pop(call_id)
            if key is not None:
                if status == "no_effect":
                    effects[key].discard(call_id)
                elif status == "unknown":
                    issues.append(Issue("unconfirmed_write", index))
        elif kind == "finish":
            finished = True
        else:
            raise ValueError(f"unrecognized type at event {index}")

    for index, _ in pending.values():
        issues.append(Issue("missing_result", index))
    if not finished:
        issues.append(Issue("missing_finish", len(events) + 1))
    return {
        "id": trace_id,
        "passed": not issues,
        "calls": calls,
        "issues": [asdict(issue) for issue in sorted(issues, key=lambda x: x.event)],
    }


def evaluate(path, policy):
    results = []
    ids = set()
    with path.open(encoding="utf-8") as stream:
        for line, raw in enumerate(stream, 1):
            if not raw.strip():
                continue
            try:
                result = audit(json.loads(raw), policy)
                if result["id"] in ids:
                    raise ValueError("duplicate trace id")
            except ValueError as exc:
                raise ValueError(f"line {line}: {exc}") from exc
            ids.add(result["id"])
            results.append(result)
    if not results:
        raise ValueError("no traces found")
    return {
        "total": len(results),
        "passed": sum(row["passed"] for row in results),
        "results": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("traces", type=Path)
    parser.add_argument("--policy", required=True, type=Path)
    args = parser.parse_args()
    try:
        policy = json.loads(args.policy.read_text(encoding="utf-8"))
        report = evaluate(args.traces, policy)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["passed"] == report["total"] else 1


if __name__ == "__main__":
    sys.exit(main())
