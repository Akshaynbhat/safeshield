"""Look for shortcuts before choosing a model: the strongest words, and how the model treats corpora it never trained on.

    .venv312\\Scripts\\python -m src.email_detection.training.diagnose

Validation, the spam set and the Ling-Spam cross-corpus set only. Writes reports/email_pipeline/shortcut_diagnosis.json.
"""

from __future__ import annotations

import numpy as np
from scipy import sparse
from sklearn.linear_model import LogisticRegression

from src.email_detection.data.build import REPORTS
from src.email_detection.training.benchmark import FPR, text_vectorizers
from src.email_detection.training.data import load
from src.url_detection.data_processing.common import write_json
from src.url_detection.training import metrics


def main() -> None:
    train, valid, spam, cross = load("train"), load("validation"), load("spam_eval"), load("cross_corpus")
    words, chars = text_vectorizers()
    X = sparse.hstack([words.fit_transform(train["text"]), chars.fit_transform(train["text"])]).tocsr()
    names = np.array(list(words.get_feature_names_out()) + [f"chars:{n}" for n in chars.get_feature_names_out()])
    model = LogisticRegression(C=4.0, max_iter=3000, class_weight="balanced", solver="liblinear").fit(X, train["y"])

    def scores(data):
        return model.predict_proba(sparse.hstack([words.transform(data["text"]), chars.transform(data["text"])]).tocsr())[:, 1]

    sv = scores(valid)
    line = metrics.threshold_for_fpr(sv, valid["y"], FPR)
    coef = model.coef_[0]
    word_only = np.array([not n.startswith("chars:") for n in names])
    top_pos = [str(n) for n in names[word_only][np.argsort(-coef[word_only])[:60]]]
    top_neg = [str(n) for n in names[word_only][np.argsort(coef[word_only])[:60]]]
    s_spam, s_cross = scores(spam), scores(cross)
    cross_legit = np.array([label == "legitimate" for label in cross["label"]])
    by_source = {}
    for source in sorted(set(valid["source"])):
        mask = np.array([s == source for s in valid["source"]])
        by_source[source] = {"n": int(mask.sum()), "legit_flagged": round(float((sv[mask & (valid["y"] == 0)] >= line).mean()), 4) if (mask & (valid["y"] == 0)).any() else None}
    out = {
        "model": "A tfidf word+char logreg C4 (diagnostic copy, not saved)", "line_at_1pct_validation_fpr": round(float(line), 4),
        "top_phishing_words": top_pos, "top_legitimate_words": top_neg,
        "spam_eval": {"n": len(s_spam), "flagged_as_phishing": round(float((s_spam >= line).mean()), 4)},
        "lingspam_legitimate": {"n": int(cross_legit.sum()), "flagged_as_phishing": round(float((s_cross[cross_legit] >= line).mean()), 4)},
        "lingspam_spam": {"n": int((~cross_legit).sum()), "flagged_as_phishing": round(float((s_cross[~cross_legit] >= line).mean()), 4)},
        "validation_by_source": by_source,
    }
    write_json(REPORTS / "shortcut_diagnosis.json", out)
    print("phishing words:", top_pos[:40])
    print("legit words:", top_neg[:40])
    print({k: out[k] for k in ("spam_eval", "lingspam_legitimate", "lingspam_spam", "validation_by_source")})


if __name__ == "__main__":
    main()
