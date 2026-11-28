"""Gather real Indian messages, clean them, find near-duplicates and split them. The text is never committed.

    python -m backend.text.collect_indian_messages      (needs scikit-learn; about two minutes)

| Source | What it is | Licence |
|---|---|---|
| imc25 | Reports of suspicious messages, 2017 to 2023, sent from Indian numbers or plainly Indian. Posted publicly, with phones, names and links masked by the authors (Agarwal et al., IMC 2025) | CC BY 4.0 |
| iiitd2011 | 2,000 SMS from 43 people in India (Yadav et al., IIIT-Delhi, 2011), from a public copy | not stated |
| junioralive | Indian Telecom SMS collection, about 2021 to 2024, contributed by users | MIT |
| paulpriyam | One person's SMS, 2016 to 2018 | not stated |
| pennywise | Bank alerts that users and developers gave an expense tracker as examples. Values are masked or made up and the wording is real | AGPL-3.0 |

Datasets without a stated licence, and the AGPL one, are used here only to measure and to train locally. None of
their text is copied into this repository.

**A report isn't a scam label.** People post their bank's and their shop's real messages too, usually when
complaining to the company. The base model's training data took every report as a scam. Labels here were decided one
message at a time from the text alone, before any model was run on it, by one annotator, an AI assistant: s scam,
g genuine service or official message, p advertising, x unclear (left out). They are in indian_message_labels.json,
keyed by a hash of the text. In the other sources the source's own spam and ham labels become advertising and
personal chat, except rows relabelled after reading. Scam-like advertising that nobody read may remain under p.

Split: a message counts once per near-duplicate group. A group with a member close to the base model's training text
is set aside. The other groups go half to dev (training and tuning) and half to final (read once per version).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import io
import json
import random
import re
import tarfile
from collections import Counter, defaultdict
from pathlib import Path

from backend.text.collect_url_data import _get
from backend.text.paths import DATA_ROOT

HERE = Path(__file__).parent
LABELS = HERE / "evaluation" / "indian_message_labels.json"
CACHE = DATA_ROOT / "datasets" / "indian_messages"
OUT = CACHE / "labelled.jsonl"
RAW = "https://raw.githubusercontent.com/"
IIITD = "princebari/-SMS-Spam-Classification-on-Indian-Dataset-A-Crowdsourced-Collection-of-Hindi-and-English-Messages"
SOURCES = {
    "imc25.csv": RAW + "reportsmishing/Smishing-Dataset-IMC25/a6175560b57387199871e51fbef6bc523d2516b4/dataset/final_dataset_output.csv",
    "junioralive.csv": RAW + "junioralive/india-spam-sms-classification/09137cc677a7d8d24caef0817de41f55a6b3ed44/dataset/spam_ham_india.csv",
    "iiitd2011.csv": f"{RAW}{IIITD}/2faeb9a823bdc1d6eee036152bd79f81759d05c3/indian_spam.csv",
    "paulpriyam.csv": RAW + "paulpriyam/spamTransliteration/a22765901e97829f513a18028aa71c6fb3045681/Personal%20SMS%20Data-set%20.csv",
    "pennywise.tar.gz": "https://codeload.github.com/sarim2000/pennywiseai-tracker/tar.gz/d6b0d26c0c95eabe5f190aaf857b2e6f3d243d42",
}
ISSUES = "https://api.github.com/repos/sarim2000/pennywiseai-tracker/issues?state=all&per_page=100&page="
INDIAN = re.compile(
    r"\b(rs\.?\s?\d|inr|lakhs?|crores?|paytm|phonepe|yono|sbi|hdfc|icici|axis bank|kotak|pnb|bank of baroda|canara|pan ?card|aadha?ar|kyc|jio|airtel"
    r"|bsnl|vodafone idea|upi|kbc|rbi|india|electricity (power|bill|will)|fastag|irctc|flipkart|lic\b|epfo|neft|bescom|bses)\b",
    re.IGNORECASE,
)
LANGUAGES = {"Hindi", "Tamil", "Telugu", "Marathi", "Kannada", "Bengali", "Gujarati", "Malayalam", "Punjabi"}
MONEY = re.compile(r"(rs\.?|inr|₹)\s*[\d,]+", re.IGNORECASE)
_KOTLIN = re.compile(r'message\s*=\s*(?:"""(.*?)"""|"((?:[^"\\]|\\.)*)")', re.DOTALL)
_NUMBER_TAG = re.compile(
    r"<(US_BANK_NUMBER|US_DRIVER_LICENSE|US_SSN|US_PASSPORT|CREDIT_CARD|IBAN_CODE|IN_PAN|IN_AADHAAR|US_ITIN|UK_NHS|CRYPTO|IP_ADDRESS|MEDICAL_LICENSE)>"
)
_WORD_TAG = re.compile(r"<(?!URL>|PHONE_NUMBER>|EMAIL_ADDRESS>|NUMBER>)[A-Z_]{3,}>")
# Similarity of character n-grams at which two messages are the same template.
SAME = 0.62
FINAL_SHARE = 50


def clean(text: str) -> str:
    text = html.unescape(text).replace("�", " ")
    text = _WORD_TAG.sub(" ", _NUMBER_TAG.sub("<NUMBER>", text))
    return re.sub(r"[ \t]+", " ", text).strip()


def key_text(text: str) -> str:
    bare = re.sub(r"<[A-Z_]+>|https?://\S+|\S+\.(?:com|in|ly|top|xyz|net|org)\S*", " ", text).lower()
    return re.sub(r"[^a-zऀ-ॿঀ-෿]+", " ", bare).strip()


def text_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _file(name: str) -> Path:
    path = CACHE / name
    if not path.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_get(SOURCES[name]))
    return path


def _rows(name: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(_file(name).read_text(encoding="utf-8", errors="replace"))))


def _pennywise() -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for page in range(1, 11):
        path = CACHE / f"pennywise_issues_{page}.json"
        if not path.exists():
            path.write_bytes(_get(ISSUES + str(page)))
        for issue in json.loads(path.read_text(encoding="utf-8")):
            if "pull_request" in issue:
                continue
            for block in re.findall(r"```[a-z]*\r?\n(.*?)```", issue["body"] or "", re.DOTALL):
                text = re.sub(r"^Sender:.*\n", "", block.strip().replace("\r", ""))
                if MONEY.search(text) and 30 < len(text) < 600 and text.count("\n") < 8 and not re.search(r"[{};]|\bval |fun ", text):
                    out.append(("pennywise_issue", text))
    with tarfile.open(_file("pennywise.tar.gz")) as archive:
        for member in sorted(archive.getmembers(), key=lambda item: item.name):
            if not re.search(r"parser-core/.*Test.*\.kt$|/test/.*arser.*\.kt$", member.name):
                continue
            handle = archive.extractfile(member)
            for match in _KOTLIN.finditer(handle.read().decode("utf-8") if handle else ""):
                text = (match.group(1) or match.group(2) or "").replace("\\n", "\n").replace('\\"', '"').strip()
                if MONEY.search(text) and 30 < len(text) < 600 and "$" not in text:
                    out.append(("pennywise_test", text))
    return out


def pool() -> list[dict]:
    csv.field_size_limit(10**8)
    rows: list[dict] = []

    def add(source: str, text: str, given: str) -> None:
        text = clean(text)
        if len(re.findall(r"\w{2,}", text)) >= 4:
            rows.append({"source": source, "text": text, "given": given})

    for row in csv.DictReader(io.StringIO(_file("imc25.csv").read_text(encoding="utf-8", errors="replace"))):
        country, language = row["original_network_country"], row["language"]
        if country == "IND" or (country == "" and (language in LANGUAGES or (language == "English" and INDIAN.search(row["text"])))):
            add("imc25", row["text"], "reported")
    for row in _rows("junioralive.csv")[1:]:
        add("junioralive", row[0], row[1])
    for row in _rows("iiitd2011.csv")[1:]:
        add("iiitd2011", row[1], row[0])
    for row in _rows("paulpriyam.csv")[1:]:
        if len(row) == 2 and row[0]:
            add("paulpriyam", row[1], row[0])
    for source, text in _pennywise():
        add(source, text, "ham")
    return rows


def grouped(rows: list[dict]) -> list[dict]:
    import numpy as np
    from sklearn.feature_extraction.text import TfidfVectorizer  # pyright: ignore[reportMissingImports]  # requirements-eval.txt

    from backend.text.evaluation.run_scam_model_eval import SCAMSHIELD, _csv, _fetch

    shield = [(split, row["text"]) for split in ("train", "val", "test") for row in _csv(_fetch(*SCAMSHIELD, f"{split}.csv")[0])]
    texts = [key_text(row["text"]) for row in rows] + [key_text(text) for _, text in shield]
    size = len(rows)
    # float32 is accepted at run time. The stubs say float64 only.
    vectorizer = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 4), sublinear_tf=True, dtype=np.float32)  # pyright: ignore[reportArgumentType]
    matrix = vectorizer.fit_transform(texts)
    flipped = matrix.T.tocsr()
    parent = list(range(size))

    def find(item: int) -> int:
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    seen: set[int] = set()
    pairs = []
    for start in range(0, size, 400):
        near = (matrix[start : min(start + 400, size)] @ flipped).tocoo()
        for row_index, column, value in zip(near.row, near.col, near.data, strict=True):
            if value < SAME:
                continue
            left, right = start + int(row_index), int(column)
            if right < size:
                pairs.append((left, right))
            elif shield[right - size][0] == "train":
                seen.add(left)
    # Groups form among messages that aren't themselves close to training text: one common template would join everything.
    for left, right in pairs:
        if (left in seen) == (right in seen):
            parent[find(left)] = find(right)
    members = defaultdict(list)
    for index in range(size):
        members[find(index)].append(index)
    rng = random.Random(11)
    out = []
    for _, group in sorted(members.items()):
        key = min(key_text(rows[index]["text"]) for index in group)
        digest = hashlib.sha256(key.encode()).hexdigest()
        split = "seen_by_base" if any(index in seen for index in group) else "final" if int(digest, 16) % 100 < FINAL_SHARE else "dev"
        givens = sorted({rows[index]["given"] for index in group})
        out.append({**rows[rng.choice(group)], "cid": digest[:12], "split": split, "givens": givens, "group_size": len(group)})
    return out


def main() -> None:
    argparse.ArgumentParser(description=__doc__).parse_args()
    labels = json.loads(LABELS.read_text(encoding="utf-8"))["messages"]
    out, unlabelled = [], 0
    for row in grouped(pool()):
        if row["split"] == "seen_by_base":
            continue
        label = labels.get(row["cid"])
        if label is None and row["source"] == "imc25":
            unlabelled += 1
            continue
        if label is None:
            label = "g" if row["source"].startswith("pennywise") else {("spam",): "p", ("ham",): "c"}.get(tuple(row["givens"]), "x")
        if label == "x":
            continue
        category = {"s": "scam", "p": "promo", "c": "chat", "g": "bank_alert" if row["source"].startswith("pennywise") else "service"}[label]
        out.append({"cid": row["cid"], "text": row["text"], "label": int(label == "s"), "category": category, "source": row["source"], "split": row["split"]})
    OUT.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in out), encoding="utf-8")
    for split in ("dev", "final"):
        print(split, dict(Counter(row["category"] for row in out if row["split"] == split)))
    print("reports without a label, left out:", unlabelled)


if __name__ == "__main__":
    main()
