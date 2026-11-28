"""Compare a track's baseline (results/) with its run after the fixes (results_after/). Prints totals and every row whose
status changed.

    python -m evaluation.stress.compare EVAL-A_text
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent


def load(folder: str, track: str) -> dict[str, dict]:
    path = HERE / folder / f"{track}.jsonl"
    return {row["id"]: row for row in (json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip())}


def main() -> None:
    for track in sys.argv[1:]:
        before, after = load("results", track), load("results_after", track)
        print(f"== {track}: before {dict(Counter(r['status'] for r in before.values()))}  after {dict(Counter(r['status'] for r in after.values()))}")
        for case_id in sorted(set(before) | set(after)):
            old, new = before.get(case_id, {}).get("status"), after.get(case_id, {}).get("status")
            if old != new:
                print(f"  {case_id}: {old} -> {new}  | {(after.get(case_id) or before.get(case_id))['actual'][:150]}")


if __name__ == "__main__":
    main()
