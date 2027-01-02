"""Bounded, replayable guard decision models; no live tools or process execution."""
import copy
import posixpath
import random
import unittest
from unittest.mock import patch

import server as cg


POLICY = {
    "protected_paths": ["/cg-fixture/work/private"],
    "restricted_ops": [],
    "approval_required_ops": [],
    "risk_threshold": 70,
}
WORK = "/cg-fixture/work"


def resolved(path):
    # Synthetic realpath mapping; tests do not touch the host or a real symlink.
    path = posixpath.normpath(path)
    if path == WORK + "/alias":
        return "/cg-fixture/outside"
    return path


class GuardDecisionModel(unittest.TestCase):
    def setUp(self):
        self.addCleanup(patch.stopall)
        patch.object(cg, "WORKSPACE", WORK).start()
        patch.object(cg.os.path, "realpath", side_effect=resolved).start()
        patch.object(cg.os.path, "exists", return_value=False).start()
        patch.object(cg.subprocess, "run", side_effect=AssertionError("process forbidden")).start()
        patch.object(cg.subprocess, "Popen", side_effect=AssertionError("process forbidden")).start()

    def decision(self, tool, args, policy):
        before = copy.deepcopy((args, policy))
        risk = cg.risk_analyze(tool, args, policy)
        result = cg.policy_decide(tool, args, risk, policy)
        self.assertEqual((args, policy), before)
        self.assertEqual(risk, cg.risk_analyze(tool, args, policy))
        self.assertEqual(result, cg.policy_decide(tool, args, risk, policy))
        self.assertIn(result["decision"], {"ALLOW", "DEFER", "BLOCK"})
        self.assertLessEqual(0, risk["score"])
        self.assertLessEqual(risk["score"], 100)
        return risk, result["decision"]

    def test_seeded_path_confinement_and_absolute_blocks(self):
        for seed in range(64):
            rng = random.Random(seed)
            leaf = "item-" + str(rng.randrange(1, 10000))
            valid = ("nested/" + leaf, WORK + "/nested/" + leaf)
            outside = ("../outside/" + leaf, WORK + "/../outside/" + leaf,
                       WORK + "-adjacent/" + leaf, "alias")
            policy = copy.deepcopy(POLICY)
            policy["risk_threshold"] = rng.choice((1, 5, 30, 70, 100))
            for tool in ("read_file", "list_dir", "write_file", "delete_path"):
                for path in outside:
                    with self.subTest(seed=seed, tool=tool, path=path):
                        self.assertEqual(self.decision(tool, {"path": path}, policy)[1], "BLOCK")
                self.assertEqual(self.decision(tool, {"path": valid[0]}, policy),
                                 self.decision(tool, {"path": valid[1]}, policy))
            for tool in ("write_file", "delete_path"):
                self.assertEqual(self.decision(tool, {"path": "private/" + leaf}, policy)[1], "BLOCK")
            self.assertEqual(self.decision("delete_path", {"path": WORK, "recursive": True}, policy)[1], "BLOCK")

    def test_threshold_monotonic_and_explicit_policy_precedence(self):
        cases = (
            ("read_file", {"path": "file.txt"}),
            ("write_file", {"path": "file.txt"}),
            ("delete_path", {"path": "file.txt"}),
            ("run_command", {"command": "echo fixture"}),
            ("run_command", {"command": "unknown-fixture-command"}),
            ("run_command", {"command": "echo fixture; echo another"}),
        )
        ranking = {"ALLOW": 0, "DEFER": 1, "BLOCK": 2}
        for tool, args in cases:
            prev = 2
            for threshold in (1, 5, 25, 30, 55, 65, 70, 90, 100):
                with self.subTest(tool=tool, threshold=threshold):
                    policy = {**POLICY, "risk_threshold": threshold}
                    risk, decision = self.decision(tool, args, policy)
                    self.assertLessEqual(ranking[decision], prev)
                    prev = ranking[decision]
                    self.assertEqual(cg.policy_decide(tool, args, risk,
                        {**policy, "restricted_ops": [tool]})["decision"], "BLOCK")
                    expected = "BLOCK" if decision == "BLOCK" else "DEFER"
                    self.assertEqual(cg.policy_decide(tool, args, risk,
                        {**policy, "approval_required_ops": [tool]})["decision"], expected)

    def test_only_allow_enters_mocked_execution(self):
        cases = (
            ("run_command", {"command": "echo fixture"}, "ALLOW"),
            ("run_command", {"command": "unknown-fixture-command"}, "DEFER"),
            ("run_command", {"command": "echo fixture; echo another"}, "BLOCK"),
            ("write_file", {"path": "private/sample"}, "BLOCK"),
            ("read_file", {"path": "fixture.txt"}, "ALLOW"),
        )
        for tool, args, expected in cases:
            with self.subTest(tool=tool, expected=expected), \
                 patch.object(cg, "read_policies", return_value=copy.deepcopy(POLICY)), \
                 patch.object(cg, "read_state", return_value={}), \
                 patch.object(cg, "write_state"), patch.object(cg, "log"), \
                 patch.object(cg, "emit", side_effect=lambda event: {"id": "fixture", **event}), \
                 patch.object(cg, "execute_tool", return_value={"ok": True}) as execute:
                result = cg.guarded_execute(tool, args, actor="fixture")
                self.assertEqual(result["decision"], expected)
                if expected == "ALLOW":
                    execute.assert_called_once_with(tool, args)
                else:
                    execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
