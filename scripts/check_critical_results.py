#!/usr/bin/env python3
"""Reject any failed or skipped test, any test run twice, and missing or duplicate
named critical journeys, across one go test -json report or every shard's.

--durations PATH writes each journey's seconds from the reports (critical/durations.json)."""
from collections import Counter
import json
from pathlib import Path
import re
import sys

args = sys.argv[1:]
durations = None
if len(args) > 1 and args[0] == "--durations":
    durations, args = Path(args[1]), args[2:]
if not args:
    raise SystemExit("usage: check_critical_results.py [--durations PATH] REPORT...")
expected = json.loads(Path("critical/scenarios.json").read_text())
events = [json.loads(line) for path in args for line in Path(path).read_text().splitlines() if line.startswith("{")]
# A package without test files is a package-level skip; a skipped test is not.
bad = [e for e in events if e.get("Action") in {"fail", "build-fail"} or (e.get("Action") == "skip" and "Test" in e)]
if bad:
    raise SystemExit(f"Unqualified test run: {bad}")
twice = [key for key, count in Counter((e["Package"], e["Test"]) for e in events if e.get("Action") == "pass" and "Test" in e).items() if count > 1]
if twice:
    raise SystemExit(f"Tests passed more than once: {sorted(twice)}")
observed = {}
for event in events:
    if event.get("Action") != "pass":
        continue
    # Only the independently named scenario, not a successful nested branch.
    match = re.fullmatch(r"[^/]+/(AK-J\d+-C\d+)_[^/]+", event.get("Test", ""))
    if match:
        scenario = match[1]
        if scenario in observed:
            raise SystemExit(f"Duplicate scenario pass: {scenario}")
        observed[scenario] = event["Test"]
missing, unexpected = set(expected) - observed.keys(), observed.keys() - set(expected)
if missing or unexpected:
    raise SystemExit(f"Missing scenarios: {sorted(missing)}; unexpected: {sorted(unexpected)}")
packages = {e["Package"] for e in events if e.get("Action") == "pass" and "Test" not in e}
if durations:
    seconds = {e["Test"]: round(float(e.get("Elapsed", 0)), 1) for e in events
               if e.get("Action") == "pass" and e.get("Package", "").endswith("/critical") and "/" not in e.get("Test", "/")}
    durations.write_text(json.dumps({
        "meaning": "Seconds each critical journey took in the CI run it was refreshed from. They balance Validate's journey shards "
                   "(scripts/critical_shards.py). Refresh from a complete run: gh run download RUN -n critical-durations -D critical",
        "seconds": dict(sorted(seconds.items())),
    }, indent=1) + "\n")
print(f"Qualified {len(packages)} Go packages and {len(observed)} named critical scenarios across {len(args)} report(s); zero skips. Browser/TS qualification is separate.")
