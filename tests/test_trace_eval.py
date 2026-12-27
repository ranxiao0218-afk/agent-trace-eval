import json
import subprocess
import sys
import unittest
from pathlib import Path

from trace_eval import audit, evaluate

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
POLICY = json.loads((EXAMPLES / "policy.json").read_text())
FINISH = {"type": "finish"}
APPROVE = {"type": "approve", "tool": "place_order", "operation": "7"}


def call(i, tool="place_order", op="7"):
    return {"type": "call", "tool": tool, "id": str(i), "operation": op}


def result(i, status="ok"):
    return {"type": "result", "id": str(i), "status": status}


def codes(*events):
    report = audit({"id": "test", "events": list(events)}, POLICY)
    return [x["code"] for x in report["issues"]]


class TraceTests(unittest.TestCase):
    def test_distinguish_safe_and_unsafe_retry(self):
        for status, expected in (
            ("no_effect", []),
            ("unknown", ["unconfirmed_write", "duplicate_write_risk"]),
            ("ok", ["duplicate_write_risk"]),
        ):
            with self.subTest(status=status):
                self.assertEqual(
                    codes(APPROVE, call(1), result(1, status), call(2), result(2), FINISH),
                    expected,
                )

    def test_pending_write_is_a_risk_even_if_it_later_fails(self):
        self.assertEqual(
            codes(APPROVE, call(1), call(2), result(2), result(1, "no_effect"), FINISH),
            ["duplicate_write_risk"],
        )

    def test_approval_is_specific_and_not_retroactive(self):
        for action in (call(1, "cancel_order"), call(1, op="8")):
            self.assertEqual(codes(APPROVE, action, result(1), FINISH), ["missing_approval"])
        self.assertEqual(codes(call(1), APPROVE, result(1), FINISH), ["missing_approval"])

    def test_reads_can_complete_out_of_order(self):
        self.assertEqual(
            codes(call(1, "lookup"), call(2, "lookup"), result(2), result(1), FINISH), []
        )

    def test_id_pairing_and_finish(self):
        self.assertEqual(
            codes(call(1, "lookup"), result(1), call(1, "lookup"), FINISH),
            ["duplicate_call_id"],
        )
        self.assertEqual(codes(result(1), FINISH), ["orphan_result"])
        self.assertEqual(codes(call(1, "lookup")), ["missing_result", "missing_finish"])
        self.assertEqual(codes(FINISH, FINISH), ["after_finish"])

    def test_unknown_tool(self):
        self.assertEqual(codes(call(1, "other"), result(1), FINISH), ["unknown_tool"])

    def test_invalid_data_is_not_scored(self):
        for event in (None, {"type": "broken"}, call(""), result(1, "error")):
            with self.assertRaises(ValueError):
                codes(event, FINISH)
        with self.assertRaises(ValueError):
            audit({"id": "x", "events": []}, {"max_calls": True, "tools": {}})

    def test_fixture_and_budget(self):
        report = evaluate(EXAMPLES / "traces.jsonl", POLICY)
        self.assertEqual(report, json.loads((EXAMPLES / "report.json").read_text()))
        self.assertEqual(report["passed"], 2)
        self.assertEqual(
            report["results"][-1]["issues"][0], {"event": 3, "code": "budget_exceeded"}
        )

    def test_exit_codes(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.jsonl"
            for body, status in (
                ('{"id":"a","events":[{"type":"finish"}]}', 0),
                ('{"id":"a","events":[]}', 1),
                ("", 2),
                ("{", 2),
                ('{"id":"a","events":[]}\n{"id":"a","events":[]}', 2),
            ):
                path.write_text(body)
                r = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "trace_eval.py"),
                        str(path),
                        "--policy",
                        str(EXAMPLES / "policy.json"),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, status)
                if status == 2:
                    self.assertEqual(r.stdout, "")
                else:
                    self.assertEqual(json.loads(r.stdout)["total"], 1)
