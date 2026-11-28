"""What the scam-message model costs on a processor: start-up, memory and time per message, in fresh processes.

    python -m backend.text.evaluation.run_model_cost [--write]

The graphics card is hidden, so this is what a machine without one sees. Threads are limited to imitate weaker machines,
which is only an imitation: a slower processor is slower per thread too. Run it with nothing else running.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

RESULTS = Path(__file__).parent / "results" / "scam_model_cost.json"
THREADS = (1, 2, 4, 0)
CHILD = r'''
import json, os, sys, time, ctypes
def memory():
    if os.name != "nt":
        import resource
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    class Counters(ctypes.Structure):
        _fields_ = [("cb", ctypes.c_ulong), ("faults", ctypes.c_ulong)] + [(name, ctypes.c_size_t) for name in ("peak", "working", "a", "b", "c", "d", "page", "peak_page")]
    found = Counters(); found.cb = ctypes.sizeof(found)
    call = ctypes.windll.psapi.GetProcessMemoryInfo
    call.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
    ctypes.windll.kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    call(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(found), found.cb)
    return found.peak / 2**20
threads = int(sys.argv[1])
start = time.perf_counter()
import torch
if threads: torch.set_num_threads(threads)
from backend.text import scam_classifier
out = {"threads": torch.get_num_threads(), "cuda_visible": torch.cuda.is_available(), "import_s": time.perf_counter() - start}
start = time.perf_counter(); out["kind"] = scam_classifier.active_model()[0]; out["check_files_s"] = time.perf_counter() - start
model = scam_classifier.HuggingFaceScamClassifier(device="cpu")
start = time.perf_counter(); model.raw_scores(["warm up"]); out["load_and_first_s"] = time.perf_counter() - start
out["peak_memory_mb"] = memory()
short = "Dear customer your SBI account will be blocked today. Update your PAN now."
long = " ".join(["We discussed the parking plan, the water tank cleaning on Sunday and the new gate timings."] * 12)
for name, text, runs in (("short_ms", short, 30), ("long_ms", long, 8)):
    times = []
    for _ in range(runs):
        start = time.perf_counter(); model.raw_scores([text]); times.append(1000 * (time.perf_counter() - start))
    times.sort(); out[name] = times[len(times) // 2]; out[name.replace("_ms", "_worst_ms")] = times[-1]
out["peak_memory_after_mb"] = memory()
print(json.dumps({key: round(value, 2) if isinstance(value, float) else value for key, value in out.items()}))
'''


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows = []
    for threads in THREADS:
        done = subprocess.run([sys.executable, "-c", CHILD, str(threads)], capture_output=True, text=True, env={**os.environ, "CUDA_VISIBLE_DEVICES": "-1", "PYTHONUTF8": "1"}, check=True)
        rows.append(json.loads(done.stdout.strip().splitlines()[-1]))
        print(rows[-1], flush=True)
    if args.write:
        report = {"run_at": datetime.now(UTC).isoformat(timespec="seconds"), "processor": platform.processor(), "cores": os.cpu_count(), "python": platform.python_version(), "runs": rows}
        RESULTS.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
