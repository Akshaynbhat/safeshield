"""Shared pieces for the stress and adversarial campaign of 26 November 2026.

Every test is one ``Case`` row: an ID, what went in, what was expected, what happened, a status and how to rerun it.
Rows go to ``evaluation/stress/results/<track>.jsonl``, never to ``backend/text/evaluation/results`` (the historical
results). Generated pictures, videos and sounds go to ``local_data/stress`` and are not committed.

Statuses: PASS, FAIL, INCONCLUSIVE (the test couldn't decide), NOT_IMPLEMENTED (nothing to test).
Provenance labels for inputs: human-verified, public-labelled, ai-synthetic, generated (made by code, so its ground
truth is known by construction), historically-exposed (data that earlier decisions already saw).
"""

from __future__ import annotations

import ctypes
import json
import os
import statistics
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from backend.text.paths import DATA_ROOT

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
# Baseline results stay in results/. Runs after a fix set STRESS_RESULTS_DIR (results_after/), so nothing is overwritten.
RESULTS = Path(os.getenv("STRESS_RESULTS_DIR") or HERE / "results")
CACHE = DATA_ROOT / "stress"
STATUSES = ("PASS", "FAIL", "INCONCLUSIVE", "NOT_IMPLEMENTED")


@dataclass
class Case:
    id: str
    group: str
    input: str
    expected: str
    actual: str = ""
    status: str = "INCONCLUSIVE"
    explanation: str = ""
    provenance: str = "ai-synthetic"
    dimension: str = "functional"  # functional, detection, robustness, performance, security, reliability
    logs: dict[str, Any] = field(default_factory=dict)
    reproduce: str = ""

    def judge(self, ok: bool | None, actual: str, explanation: str = "", **logs: Any) -> Case:
        self.actual = actual
        self.status = "INCONCLUSIVE" if ok is None else "PASS" if ok else "FAIL"
        self.explanation = explanation
        self.logs.update(logs)
        return self


def isolate_app() -> None:
    """Point the app at a throwaway case store and keep it offline, before it is imported."""
    os.environ["CASE_STORE_PATH"] = str(Path(tempfile.mkdtemp(prefix="trustfeed-stress-")) / "cases.db")
    os.environ.setdefault("LINK_THREAT_FEEDS", "off")
    os.environ.setdefault("TEXT_SCAM_CLASSIFIER_WARMUP", "off")
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))


def write(track: str, cases: list[Case], summary: dict[str, Any]) -> Path:
    RESULTS.mkdir(parents=True, exist_ok=True)
    path = RESULTS / f"{track}.jsonl"
    with path.open("w", encoding="utf-8") as handle:
        for case in cases:
            assert case.status in STATUSES, case.status
            handle.write(json.dumps(asdict(case), ensure_ascii=False) + "\n")
    counts: dict[str, int] = {}
    for case in cases:
        counts[case.status] = counts.get(case.status, 0) + 1
    (RESULTS / f"{track}_summary.json").write_text(json.dumps({"track": track, "cases": len(cases), "statuses": counts, **summary}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


class _Counters(ctypes.Structure):
    # PROCESS_MEMORY_COUNTERS: two DWORDs, then SIZE_Ts.
    _fields_ = [("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong)] + [(name, ctypes.c_size_t) for name in (
        "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
        "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage",
    )]


def _counters(pid: int | None = None) -> _Counters | None:
    """This process's memory counters, or another's by ID, from the Windows API. None elsewhere or on failure."""
    if os.name != "nt":
        return None
    kernel, psapi = ctypes.windll.kernel32, ctypes.windll.psapi
    kernel.GetCurrentProcess.restype = ctypes.c_void_p
    kernel.OpenProcess.restype = ctypes.c_void_p
    psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Counters), ctypes.c_ulong]
    handle = kernel.GetCurrentProcess() if pid is None else kernel.OpenProcess(0x0410, False, pid)
    if not handle:
        return None
    counters = _Counters()
    counters.cb = ctypes.sizeof(_Counters)
    ok = psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)
    if pid is not None:
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel.CloseHandle(handle)
    return counters if ok else None


def peak_memory_mb(pid: int | None = None) -> float | None:
    counters = _counters(pid)
    return round(counters.PeakWorkingSetSize / 2**20, 1) if counters else None


def current_memory_mb(pid: int | None = None) -> float | None:
    counters = _counters(pid)
    return round(counters.WorkingSetSize / 2**20, 1) if counters else None


@contextmanager
def timed(store: list[float]):
    started = time.perf_counter()
    yield
    store.append(time.perf_counter() - started)


def percentiles(seconds: list[float]) -> dict[str, float | int]:
    if not seconds:
        return {"n": 0}
    ordered = sorted(seconds)
    pick = lambda share: ordered[min(len(ordered) - 1, int(round(share * (len(ordered) - 1))))]
    return {
        "n": len(ordered),
        "p50_ms": round(1000 * pick(0.5), 1),
        "p95_ms": round(1000 * pick(0.95), 1),
        "p99_ms": round(1000 * pick(0.99), 1),
        "mean_ms": round(1000 * statistics.fmean(ordered), 1),
        "max_ms": round(1000 * ordered[-1], 1),
    }


def wilson(hits: int, size: int) -> list[float] | None:
    if not size:
        return None
    z, share = 1.96, hits / size
    middle = (share + z * z / (2 * size)) / (1 + z * z / size)
    half = z * (share * (1 - share) / size + z * z / (4 * size * size)) ** 0.5 / (1 + z * z / size)
    return [round(max(0.0, middle - half), 3), round(min(1.0, middle + half), 3)]
