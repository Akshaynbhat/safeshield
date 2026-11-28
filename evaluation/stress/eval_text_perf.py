"""EVAL-A performance: the scam-message model on the processor and the graphics card, each in a fresh process.

    .venv312/Scripts/python -m evaluation.stress.eval_text_perf

Cold start is import, load and the first message. Warm is one message at a time, as the API reads them, then batches
of 32, as the evaluation scripts read them. Messages are the synthetic suite's, repeated.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

CHILD = "--child"


def child(device: str) -> None:
    os.environ["TEXT_MODEL_DEVICE"] = device
    started = time.perf_counter()
    from backend.text import scam_classifier
    from evaluation.stress.harness import current_memory_mb, peak_memory_mb, percentiles
    from evaluation.stress.text_cases import CASES

    texts = [text for _, _, _, text in CASES]
    runner = scam_classifier.default_runner()
    first = runner.run(texts[0])
    cold = time.perf_counter() - started
    seconds = []
    for _ in range(2):
        for text in texts:
            begun = time.perf_counter()
            runner.run(text)
            seconds.append(time.perf_counter() - begun)
    backend = runner._backend  # type: ignore[attr-defined]
    begun = time.perf_counter()
    backend.predict(texts * 4)
    batch_seconds = time.perf_counter() - begun
    out = {
        "device": device,
        "first_status": first.status,
        "cold_start_s": round(cold, 2),
        "warm_one_at_a_time": percentiles(seconds),
        "batched_messages_per_s": round(len(texts) * 4 / batch_seconds, 1),
        "working_set_mb": current_memory_mb(),
        "peak_working_set_mb": peak_memory_mb(),
    }
    if device == "cuda":
        import torch

        out["gpu_peak_allocated_mb"] = round(torch.cuda.max_memory_allocated() / 2**20, 1)
        out["gpu_name"] = torch.cuda.get_device_name(0)
    print(json.dumps(out))


def main() -> None:
    if len(sys.argv) > 2 and sys.argv[1] == CHILD:
        child(sys.argv[2])
        return
    from evaluation.stress.harness import RESULTS

    runs = []
    for device in ("cpu", "cuda"):
        done = subprocess.run([sys.executable, "-m", "evaluation.stress.eval_text_perf", CHILD, device], capture_output=True, text=True, timeout=900, check=False)
        line = next((line for line in reversed(done.stdout.splitlines()) if line.startswith("{")), None)
        runs.append(json.loads(line) if line else {"device": device, "error": done.stderr[-500:]})
        print(runs[-1], flush=True)
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "EVAL-A_text_performance.json").write_text(json.dumps({"measured_at": time.strftime("%Y-%m-%d %H:%M"), "runs": runs}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
