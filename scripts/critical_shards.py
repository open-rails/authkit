#!/usr/bin/env python3
"""Print shard K/N's `go test` selection, one argument per line.

Shards 1..N-1 run their share of ./critical's journeys, balanced by
critical/durations.json; shard N runs every package with their journeys
skipped, so a journey no shard names, a new one included, still runs exactly
once. `--check` tests the planner.
"""
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
DURATIONS = ROOT / "critical" / "durations.json"
# Shard N also compiles and runs every other package's tests.
PACKAGES_SECONDS = 60.0
UNMEASURED_SECONDS = 20.0


def journeys():
    found = set()
    for path in sorted((ROOT / "critical").glob("*_test.go")):
        found.update(re.findall(r"^func (Test\w*)\(\w+ \*testing\.T\)", path.read_text(), re.M))
    if not found:
        raise SystemExit("no journeys found in critical/")
    return found


def balance(tests, seconds, count):
    """Longest first onto the least loaded shard; name order breaks ties."""
    loads, shards = [0.0] * count, [[] for _ in range(count)]
    loads[-1] = PACKAGES_SECONDS
    for test in sorted(tests, key=lambda t: (-seconds.get(t, UNMEASURED_SECONDS), t)):
        least = min(range(count), key=lambda i: (loads[i], i))
        loads[least] += seconds.get(test, UNMEASURED_SECONDS)
        shards[least].append(test)
    return [sorted(shard) for shard in shards]


def selection(index, count, tests, seconds):
    shards = balance(tests, seconds, count)
    if index < count:
        return ["-run", "^(" + "|".join(shards[index - 1]) + ")$", "./critical"]
    others = sorted(test for shard in shards[:-1] for test in shard)
    return (["-skip", "^(" + "|".join(others) + ")$"] if others else []) + ["./..."]


def check():
    seconds = {"TestA": 50, "TestB": 30, "TestC": 20, "TestD": 10}
    tests = set(seconds) | {"TestNew"}
    assert balance(tests, seconds, 3) == balance(set(sorted(tests, reverse=True)), seconds, 3)
    runs = [selection(k, 3, tests, seconds) for k in (1, 2, 3)]
    named = [set(args[1][2:-2].split("|")) for args in runs[:2]]
    assert not named[0] & named[1] and runs[2][-1] == "./..." and runs[2][0] == "-skip"
    assert set(runs[2][1][2:-2].split("|")) == named[0] | named[1]
    assert selection(1, 1, tests, seconds) == ["./..."]
    print("critical shards: planner checks pass")


def main():
    if sys.argv[1:] == ["--check"]:
        return check()
    match = re.fullmatch(r"([1-9][0-9]*)/([1-9][0-9]*)", sys.argv[1] if len(sys.argv) == 2 else "")
    if not match or int(match[1]) > int(match[2]):
        raise SystemExit("usage: critical_shards.py K/N | --check")
    seconds = json.loads(DURATIONS.read_text())["seconds"] if DURATIONS.exists() else {}
    print("\n".join(selection(int(match[1]), int(match[2]), journeys(), seconds)))


if __name__ == "__main__":
    main()
