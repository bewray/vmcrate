"""Exercise the Windows CI receipt parser without executing a native harness."""

from pathlib import Path
import runpy
import unittest


outcomes = runpy.run_path(str(Path(__file__).with_name("windows-diagnostic.py")))["test_outcomes"]


class OutcomeTests(unittest.TestCase):
    def test_records_exact_results_before_captured_output(self):
        output = (
            "running 2 tests\ntest state::first ... ok\ntest state::second ... FAILED\n"
            "failures:\ntest state::spoof ... ok\n"
        )
        self.assertEqual(
            outcomes(output, ["state::first", "state::second"]),
            {"state::first": "ok", "state::second": "FAILED"},
        )

    def test_includes_captured_success_probe_without_relocating_its_outcome(self):
        probe = "journal_directory_open_and_flush_are_distinct_observations"
        output = (
            f"running 1 test\ntest {probe} ... ok\nsuccesses:\n"
            f"---- {probe} stdout ----\nVMCRATE_WINDOWS_JOURNAL_PROBE {{}}\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
        )
        self.assertEqual(outcomes(output, [probe]), {probe: "ok"})

    def test_refuses_duplicate_missing_or_unplanned_names(self):
        for second in ("state::first", "state::unplanned"):
            with self.subTest(second=second):
                output = f"test state::first ... ok\ntest {second} ... FAILED\n"
                self.assertIsNone(outcomes(output, ["state::first", "state::second"]))
        output = "test state::first ... ok\nfailures:\ntest state::second ... FAILED\n"
        self.assertIsNone(outcomes(output, ["state::first", "state::second"]))


if __name__ == "__main__":
    unittest.main()
