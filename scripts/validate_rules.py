#!/usr/bin/env python3
"""Validate the Sigma rules in sigma/ for structure and consistency.

Checks each rule has the required fields, a unique UUID id, a valid level, an
ATT&CK technique tag, and a detection block with a condition. Stdlib + PyYAML.

    python3 scripts/validate_rules.py
"""
import glob
import os
import re
import sys

import yaml

REQUIRED = ["title", "id", "description", "logsource", "detection", "level", "tags"]
LEVELS = {"informational", "low", "medium", "high", "critical"}
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
ATTACK_RE = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")


def validate(path, seen_ids):
    errors = []
    with open(path, "r", encoding="utf-8") as fh:
        rule = yaml.safe_load(fh)

    if not isinstance(rule, dict):
        return [f"{path}: not a YAML mapping"]

    for field in REQUIRED:
        if field not in rule:
            errors.append(f"{path}: missing '{field}'")

    rid = rule.get("id", "")
    if rid and not UUID_RE.match(str(rid)):
        errors.append(f"{path}: id is not a valid UUID")
    if rid in seen_ids:
        errors.append(f"{path}: duplicate id {rid} (also in {seen_ids[rid]})")
    else:
        seen_ids[rid] = path

    if rule.get("level") not in LEVELS:
        errors.append(f"{path}: level '{rule.get('level')}' not in {sorted(LEVELS)}")

    tags = rule.get("tags") or []
    if not any(ATTACK_RE.match(t) for t in tags):
        errors.append(f"{path}: no ATT&CK technique tag (attack.tXXXX)")

    detection = rule.get("detection") or {}
    if "condition" not in detection:
        errors.append(f"{path}: detection has no 'condition'")

    return errors


def main():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    rules = sorted(glob.glob(os.path.join(here, "sigma", "*.yml")))
    if not rules:
        print("no rules found")
        return 1

    seen_ids = {}
    all_errors = []
    for path in rules:
        all_errors += validate(path, seen_ids)

    if all_errors:
        for err in all_errors:
            print("FAIL", err)
        print(f"\n{len(all_errors)} problem(s) across {len(rules)} rule(s).")
        return 1

    print(f"OK: {len(rules)} rules valid.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
