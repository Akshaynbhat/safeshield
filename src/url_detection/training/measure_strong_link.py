"""How often would an address alone reach Critical if two independent kinds of evidence had to agree? Validation only.

    .venv312\\Scripts\\python -m src.url_detection.training.measure_strong_link

Today an address alone stops at 0.75 (High). Candidate rule: Critical when a strong address rule (lookalike of a listed
brand, or a domain built from bait words) AND a URL model at its High line both fire, as they read different things
(a curated brand list against learnt character patterns). Measured on the validation split; the test split is not read.
Writes reports/url_pipeline/strong_link_validation.json.
"""

from __future__ import annotations

import time
from collections import Counter

import numpy as np

from backend.api.app.address import read_address
from backend.text.host_kind import POPULAR, USER_CONTENT, VETTED
from backend.text.links import _bait_sign, _host, _lookalike_signs, find_lookalike
from src.url_detection.data_processing.common import REPORTS, write_json
from src.url_detection.inference import classifier
from src.url_detection.training.data import load


def main() -> None:
    started = time.perf_counter()
    model, reason = classifier()
    if model is None:
        raise SystemExit(reason)
    data = load("validation", columns=["url", "label", "category"])
    labels = np.array(data["label"], dtype=np.int8)
    strong, models_high, legacy_high, classifier_high, kinds = [], [], [], [], []
    for url in data["url"]:
        host = _host(url)
        signs = _lookalike_signs(find_lookalike(host), host) if host else []
        bait = _bait_sign(host) if host else None
        strong.append(any(sign.strength == "strong" for sign in signs) or (bait is not None and bait.strength == "strong"))
        address = read_address(url)
        popular = address.kind.kind in (POPULAR, VETTED)
        verdict = model.score(url, popular=popular)
        c_high = verdict.status == "complete" and verdict.level == "high" and not popular and address.kind.kind != USER_CONTENT and not address.unjudgeable
        l_high = address.counts
        classifier_high.append(c_high)
        legacy_high.append(l_high)
        models_high.append(c_high or l_high)
        kinds.append(address.kind.kind)
    strong_a, models_a, legacy_a, clf_a = map(np.array, (strong, models_high, legacy_high, classifier_high))
    benign, malicious = labels == 0, labels == 1

    def rate(mask: np.ndarray) -> dict[str, float | int]:
        return {"genuine_flagged": int((mask & benign).sum()), "genuine_rate": round(float((mask & benign).sum() / benign.sum()), 6),
                "malicious_caught": int((mask & malicious).sum()), "malicious_rate": round(float((mask & malicious).sum() / malicious.sum()), 4)}

    rules = {
        "strong_rule_alone": strong_a,
        "either_model_high_alone (today's High)": models_a,
        "strong_rule_and_either_model_high": strong_a & models_a,
        "both_url_models_high": legacy_a & clf_a,
        "strong_rule_and_both_models_high": strong_a & legacy_a & clf_a,
    }
    results = {"validation_urls": int(labels.size), "genuine": int(benign.sum()), "malicious": int(malicious.sum()),
               "rules": {name: rate(mask) for name, mask in rules.items()},
               "genuine_hits_by_host_kind": {name: dict(Counter(np.array(kinds)[mask & benign].tolist())) for name, mask in rules.items() if (mask & benign).any()},
               "seconds": round(time.perf_counter() - started)}
    write_json(REPORTS / "strong_link_validation.json", results)
    for name, row in results["rules"].items():
        print(f"{name:42} genuine {row['genuine_flagged']:5} ({row['genuine_rate']:.4%})  malicious {row['malicious_caught']:6} ({row['malicious_rate']:.1%})")


if __name__ == "__main__":
    main()
