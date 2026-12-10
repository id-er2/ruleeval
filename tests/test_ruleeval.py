import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ruleeval


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = ruleeval.main(argv)
    return code, out.getvalue(), err.getvalue()


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.log = os.path.join(self.dir, "app.log")
        self.rule = os.path.join(self.dir, "rule.json")

    def tearDown(self):
        self.tmp.cleanup()

    def write_log(self, lines):
        with open(self.log, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    def write_rule(self, rule, name="rule.json"):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rule, f)
        return path


SSH_RULE = {
    "id": "ssh-bruteforce",
    "title": "Possible SSH brute force",
    "severity": "high",
    "match": [{"field": "message", "op": "contains", "value": "Failed password"}],
    "threshold": {"count": 3, "extract": "from (\\S+)"},
}


class TestRules(Fixture):
    def test_rule_fires_over_threshold(self):
        self.write_rule(SSH_RULE)
        lines = ['Failed password for root from %s' % ip
                 for ip in ["10.0.0.1"] * 3 + ["10.0.0.2"] * 2]
        self.write_log(lines)
        code, out, _ = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 1)
        self.assertIn("[HIGH] Possible SSH brute force", out)
        self.assertIn("10.0.0.1: 3", out)
        self.assertNotIn("10.0.0.2", out)

    def test_under_threshold_is_quiet(self):
        self.write_rule(SSH_RULE)
        self.write_log(["Failed password for root from 10.0.0.1"] * 2)
        code, out, _ = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 0)
        self.assertIn("no alerts", out)

    def test_rule_without_threshold_counts_matches(self):
        rule = {"id": "r1", "title": "Any error", "severity": "low",
                "match": [{"field": "message", "op": "contains", "value": "ERROR"}]}
        self.write_rule(rule)
        self.write_log(["INFO ok", "ERROR one", "ERROR two"])
        code, out, _ = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 1)
        self.assertIn("2 matching entries", out)

    def test_equals_and_regex_ops(self):
        rule = {"id": "r2", "title": "Admin path probed",
                "match": [{"field": "path", "op": "regex", "value": r"^/admin"},
                          {"field": "method", "op": "equals", "value": "GET"}]}
        self.write_rule(rule)
        self.write_log([
            json.dumps({"method": "GET", "path": "/admin/config"}),
            json.dumps({"method": "POST", "path": "/admin/config"}),
            json.dumps({"method": "GET", "path": "/home"}),
        ])
        code, out, _ = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 1)
        self.assertIn("1 matching entry", out)

    def test_all_conditions_must_match(self):
        rule = {"id": "r3", "title": "t",
                "match": [{"op": "contains", "value": "a"},
                          {"op": "contains", "value": "b"}]}
        self.write_rule(rule)
        self.write_log(["only a here"])
        code, out, _ = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 0)
        self.assertIn("no alerts", out)

    def test_exists_op(self):
        rule = {"id": "r4", "title": "has user agent",
                "match": [{"field": "ua", "op": "exists"}]}
        self.write_rule(rule)
        self.write_log([json.dumps({"ua": "curl"}), json.dumps({"path": "/"})])
        code, out, _ = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 1)
        self.assertIn("1 matching entry", out)

    def test_missing_field_never_matches(self):
        rule = {"id": "r5", "title": "t",
                "match": [{"field": "nope", "op": "contains", "value": "x"}]}
        self.write_rule(rule)
        self.write_log(["x x x"])
        code, _, _ = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 0)

    def test_blank_lines_ignored(self):
        rule = {"id": "r6", "title": "t",
                "match": [{"op": "contains", "value": "x"}]}
        self.write_rule(rule)
        self.write_log(["x", "", "   ", "x"])
        code, out, _ = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 1)
        self.assertIn("2 matching entries", out)

    def test_severity_filter(self):
        low = {"id": "low1", "title": "minor", "severity": "low",
               "match": [{"op": "contains", "value": "x"}]}
        high = dict(low, id="high1", title="major", severity="high")
        self.write_rule(low, "a.json")
        self.write_rule(high, "b.json")
        self.write_log(["x"])
        code, out, _ = run(["--rules", self.dir, "--log", self.log,
                            "--min-severity", "high"])
        self.assertEqual(code, 1)
        self.assertIn("major", out)
        self.assertNotIn("minor", out)
        self.assertIn("1 rule fired", out)

    def test_rules_sorted_by_severity(self):
        low = {"id": "low1", "title": "minor", "severity": "low",
               "match": [{"op": "contains", "value": "x"}]}
        crit = dict(low, id="crit1", title="severe", severity="critical")
        self.write_rule(low, "a.json")
        self.write_rule(crit, "b.json")
        self.write_log(["x"])
        _, out, _ = run(["--rules", self.dir, "--log", self.log])
        self.assertLess(out.index("severe"), out.index("minor"))

    def test_rule_directory_loaded_sorted(self):
        self.write_rule({"id": "a", "title": "t",
                         "match": [{"op": "contains", "value": "x"}]}, "1.json")
        self.write_rule({"id": "b", "title": "t",
                         "match": [{"op": "contains", "value": "x"}]}, "2.json")
        self.write_log(["x"])
        code, out, _ = run(["--rules", self.dir, "--log", self.log])
        self.assertEqual(code, 1)
        self.assertIn("2 rules fired", out)

    def test_json_output_shape(self):
        self.write_rule(SSH_RULE)
        self.write_log(["Failed password for root from 10.0.0.9"] * 3)
        code, out, _ = run(["--rules", self.rule, "--log", self.log, "--json"])
        self.assertEqual(code, 1)
        [alert] = json.loads(out)
        self.assertEqual(alert["id"], "ssh-bruteforce")
        self.assertEqual(alert["severity"], "high")
        self.assertEqual(alert["groups"], {"10.0.0.9": 3})

    def test_json_empty_is_empty_list(self):
        self.write_rule(SSH_RULE)
        self.write_log(["nothing suspicious"])
        code, out, _ = run(["--rules", self.rule, "--log", self.log, "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), [])

    def test_multiple_logs_combined(self):
        self.write_rule(SSH_RULE)
        other = os.path.join(self.dir, "other.log")
        self.write_log(["Failed password for root from 10.0.0.1"] * 2)
        with open(other, "w") as f:
            f.write("Failed password for root from 10.0.0.1\n")
        code, out, _ = run(["--rules", self.rule, "--log", self.log, other])
        self.assertEqual(code, 1)
        self.assertIn("10.0.0.1: 3", out)

    def test_description_printed(self):
        rule = dict(SSH_RULE, description="Watch for password guessing.")
        self.write_rule(rule)
        self.write_log(["Failed password for root from 10.0.0.1"] * 3)
        _, out, _ = run(["--rules", self.rule, "--log", self.log])
        self.assertIn("Watch for password guessing.", out)


class TestValidation(Fixture):
    def test_bad_json_rule_rejected(self):
        with open(self.rule, "w") as f:
            f.write("{not json")
        self.write_log(["x"])
        code, _, err = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 2)
        self.assertIn("cannot read rule", err)

    def test_missing_fields_rejected(self):
        self.write_rule({"severity": "high"})
        self.write_log(["x"])
        code, _, err = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 2)
        self.assertIn("missing id", err)
        self.assertIn("missing title", err)
        self.assertIn("match must be", err)

    def test_bad_severity_rejected(self):
        self.write_rule({"id": "x", "title": "t", "severity": "extreme",
                         "match": [{"op": "contains", "value": "x"}]})
        self.write_log(["x"])
        code, _, err = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 2)
        self.assertIn("severity must be one of", err)

    def test_bad_threshold_rejected(self):
        self.write_rule({"id": "x", "title": "t",
                         "match": [{"op": "contains", "value": "x"}],
                         "threshold": {"count": 0}})
        self.write_log(["x"])
        code, _, err = run(["--rules", self.rule, "--log", self.log])
        self.assertEqual(code, 2)
        self.assertIn("threshold.count", err)

    def test_missing_log_file_fails(self):
        self.write_rule({"id": "x", "title": "t",
                         "match": [{"op": "contains", "value": "x"}]})
        code, _, err = run(["--rules", self.rule, "--log",
                            os.path.join(self.dir, "nope.log")])
        self.assertEqual(code, 2)

    def test_empty_rules_dir_fails(self):
        self.write_log(["x"])
        code, _, err = run(["--rules", self.dir, "--log", self.log])
        self.assertEqual(code, 2)
        self.assertIn("no rule files found", err)


if __name__ == "__main__":
    unittest.main()
