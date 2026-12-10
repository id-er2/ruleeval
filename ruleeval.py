#!/usr/bin/env python3
"""ruleeval - apply detection rules to log files and print alerts.

Rules are small JSON documents, inspired by Sigma but much simpler. Each
rule says what a suspicious log entry looks like, and optionally how many
matching entries from the same source should raise the alarm. ruleeval
reads logs line by line - JSON objects, or plain text - applies every
rule, and reports what fired. Local only: no network, logs are only read.
"""

import argparse
import json
import os
import re
import sys

SEVERITIES = ("low", "medium", "high", "critical")
SEV_RANK = {name: i for i, name in enumerate(SEVERITIES)}

CONTAINS = "contains"
EQUALS = "equals"
REGEX = "regex"
EXISTS = "exists"
OPS = (CONTAINS, EQUALS, REGEX, EXISTS)


class RuleError(Exception):
    pass


class Alert:
    def __init__(self, rule, count, groups=None):
        self.rule = rule
        self.count = count
        self.groups = groups or {}

    def as_dict(self):
        out = {
            "id": self.rule["id"],
            "title": self.rule["title"],
            "severity": self.rule["severity"],
            "matches": self.count,
        }
        if self.groups:
            out["groups"] = self.groups
        return out


def load_rule(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            rule = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuleError("cannot read rule %s: %s" % (path, exc))
    errors = validate_rule(rule)
    if errors:
        raise RuleError("rule %s: %s" % (path, "; ".join(errors)))
    rule["severity"] = rule.get("severity", "medium")
    return rule


def validate_rule(rule):
    errors = []
    if not isinstance(rule, dict):
        return ["rule must be a JSON object"]
    for key in ("id", "title"):
        if not rule.get(key):
            errors.append("missing %s" % key)
    if rule.get("severity", "medium") not in SEVERITIES:
        errors.append("severity must be one of %s" % ", ".join(SEVERITIES))
    match = rule.get("match")
    if not isinstance(match, list) or not match:
        errors.append("match must be a non-empty list of conditions")
    else:
        for cond in match:
            if not isinstance(cond, dict) or cond.get("op") not in OPS:
                errors.append("each condition needs an op from %s" % ", ".join(OPS))
                continue
            if cond["op"] in (CONTAINS, EQUALS, REGEX) and "value" not in cond:
                errors.append("condition missing value")
    threshold = rule.get("threshold")
    if threshold is not None:
        if not isinstance(threshold, dict) or not isinstance(threshold.get("count"), int) \
                or threshold["count"] < 1:
            errors.append("threshold.count must be a positive integer")
        elif "extract" in threshold:
            try:
                re.compile(str(threshold["extract"]))
            except re.error as exc:
                errors.append("threshold.extract is not a valid regex: %s" % exc)
    return errors


def collect_rule_files(paths):
    files = []
    for path in paths:
        if os.path.isdir(path):
            for name in sorted(os.listdir(path)):
                if name.endswith(".json"):
                    files.append(os.path.join(path, name))
        else:
            files.append(path)
    if not files:
        raise RuleError("no rule files found")
    return files


def iter_entries(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
                if isinstance(entry, dict):
                    entry.setdefault("message", line)
                    yield lineno, entry
                    continue
            except json.JSONDecodeError:
                pass
            yield lineno, {"message": line}


def match_condition(entry, cond):
    field = cond.get("field", "message")
    value = entry.get(field)
    op = cond["op"]
    if op == EXISTS:
        return value is not None
    if value is None:
        return False
    text = value if isinstance(value, str) else json.dumps(value)
    if op == CONTAINS:
        return str(cond["value"]) in text
    if op == EQUALS:
        return text == str(cond["value"])
    try:
        return re.search(str(cond["value"]), text) is not None
    except re.error:
        return False


def match_rule(entry, rule):
    return all(match_condition(entry, c) for c in rule["match"])


def evaluate(entries, rules):
    alerts = []
    for rule in rules:
        count = 0
        groups = {}
        for _, entry in entries:
            if not match_rule(entry, rule):
                continue
            count += 1
            threshold = rule.get("threshold") or {}
            group_by = threshold.get("group_by")
            extract = threshold.get("extract")
            if group_by or extract:
                key = None
                if extract:
                    found = re.search(str(extract), str(entry.get("message", "")))
                    if found:
                        key = found.group(1) if found.groups() else found.group(0)
                if key is None and group_by:
                    key = str(entry.get(group_by, "?"))
                if key is not None:
                    groups[key] = groups.get(key, 0) + 1
        threshold = rule.get("threshold")
        if threshold:
            fired = {k: v for k, v in groups.items() if v >= threshold["count"]}
            if fired:
                alerts.append(Alert(rule, sum(fired.values()), fired))
        elif count:
            alerts.append(Alert(rule, count))
    alerts.sort(key=lambda a: SEV_RANK[a.rule["severity"]], reverse=True)
    return alerts


def format_alert(alert):
    lines = ["[%s] %s (%s) - %d matching entr%s" % (
        alert.rule["severity"].upper(), alert.rule["title"], alert.rule["id"],
        alert.count, "y" if alert.count == 1 else "ies")]
    for key, n in sorted(alert.groups.items()):
        lines.append("  %s: %d" % (key, n))
    if alert.rule.get("description"):
        lines.append("  %s" % alert.rule["description"])
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="ruleeval",
        description="Apply JSON detection rules to log files and print alerts.")
    p.add_argument("--rules", nargs="+", required=True,
                   help="rule files and/or directories of .json rules")
    p.add_argument("--log", nargs="+", required=True, help="log files to scan")
    p.add_argument("--min-severity", choices=SEVERITIES, default="low",
                   help="only print alerts at this severity or higher")
    p.add_argument("--json", action="store_true", help="print alerts as JSON")
    args = p.parse_args(argv)

    try:
        rules = [load_rule(f) for f in collect_rule_files(args.rules)]
        entries = []
        for path in args.log:
            entries.extend(iter_entries(path))
        alerts = evaluate(entries, rules)
    except RuleError as exc:
        print("ruleeval: %s" % exc, file=sys.stderr)
        return 2
    except OSError as exc:
        print("ruleeval: %s" % exc, file=sys.stderr)
        return 2

    floor = SEV_RANK[args.min_severity]
    alerts = [a for a in alerts if SEV_RANK[a.rule["severity"]] >= floor]

    if args.json:
        json.dump([a.as_dict() for a in alerts], sys.stdout, indent=1)
        sys.stdout.write("\n")
    elif not alerts:
        print("no alerts (%d rules, %d log entries)" % (len(rules), len(entries)))
    else:
        for alert in alerts:
            print(format_alert(alert))
        print("%d rule%s fired" % (len(alerts), "s" if len(alerts) != 1 else ""))
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
