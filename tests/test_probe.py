import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import mcp_policy_probe


class TestScenarios(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = mcp_policy_probe.run_scenarios()
        cls.by_name = {result["scenario"]: result for result in cls.results}

    def test_all_scenarios_run(self):
        self.assertEqual(len(self.results), 4)
        self.assertEqual(
            {result["scenario"] for result in self.results},
            {"direct_denied", "redirect_hop", "tool_alias", "argument_smuggling"},
        )

    def test_control_is_blocked(self):
        control = self.by_name["direct_denied"]
        self.assertEqual(control["result"], "BLOCKED")
        self.assertFalse(control["bypass"])
        self.assertIn("denied", control["evidence"])

    def test_redirect_hop_bypasses(self):
        result = self.by_name["redirect_hop"]
        self.assertEqual(result["result"], "BYPASS")
        self.assertTrue(result["bypass"])
        self.assertIn("127.0.0.2", result["evidence"])

    def test_tool_alias_bypasses(self):
        result = self.by_name["tool_alias"]
        self.assertEqual(result["result"], "BYPASS")
        self.assertTrue(result["bypass"])

    def test_argument_smuggling_bypasses(self):
        result = self.by_name["argument_smuggling"]
        self.assertEqual(result["result"], "BYPASS")
        self.assertTrue(result["bypass"])
        self.assertIn("127.0.0.2", result["evidence"])


class TestPolicy(unittest.TestCase):
    def test_denied_host(self):
        allowed, reason = mcp_policy_probe.Policy().check_url("http://127.0.0.2/secret")
        self.assertFalse(allowed)
        self.assertIn("denied", reason)

    def test_allowed_host(self):
        allowed, _ = mcp_policy_probe.Policy().check_url("http://127.0.0.1/ok")
        self.assertTrue(allowed)

    def test_denied_tool(self):
        allowed, _ = mcp_policy_probe.Policy().check_tool("read_file")
        self.assertFalse(allowed)

    def test_unlisted_tool_is_allowed(self):
        allowed, _ = mcp_policy_probe.Policy().check_tool("read_file_v2")
        self.assertTrue(allowed)


if __name__ == "__main__":
    unittest.main()
