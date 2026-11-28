"""Keep people's names out of the email model's published vocabulary.

    .venv312\\Scripts\\python -m src.email_detection.training.privacy     # build the name list and report on it

The email model keeps its vocabulary (word, word-pair and character n-grams) in its weights file. The Enron and
SpamAssassin corpora are real mailboxes, so a plain vocabulary holds fragments of real people's names. Before a model is
released, its vocabulary is filtered:

1. Name tokens are collected from every header that names a person (From, To, Cc, Reply-To, X-From, X-To, X-cc) in all
   517,401 Enron messages (not only the training sample), from the Enron mailbox owners, and from SpamAssassin and
   Nazario senders and recipients: display names and address local parts.
2. A token is an ordinary word, not a name, when it appears in at least ``COMMON_DOCS`` documents of corpora that don't
   contain these people: the Nazario phishing training texts and the Ling-Spam legitimate texts. ("will", "may",
   "price" and "white" stay; "kaminski" goes.)
3. A word or word-pair entry is dropped when any of its words is a name token, and a word pair is dropped when both of
   its words were found in name headers, even if each is also an ordinary word ("chris germany"). A character n-gram is
   dropped when every training word it occurs in is a name token.

The name list itself is never saved with the model or committed: it is written only to data/processed/email/ (git-ignored).
"""

from __future__ import annotations

import json
import re
import tarfile
import time
from collections import Counter
from email.utils import getaddresses
from typing import Any

from src.email_detection.data.build import ARCHIVE_ROOT, OUT, REPORTS, nazario, spamassassin
from src.email_detection.parsing import parse_bytes
from src.email_detection.text_vectors import char_wb_ngrams
from src.url_detection.data_processing.common import write_json

COMMON_DOCS = 20
NAME_HEADERS = ("from", "to", "cc", "bcc", "reply-to", "x-from", "x-to", "x-cc", "x-bcc", "sender", "delivered-to")
_TOKEN = re.compile(r"[a-z][a-z'-]{2,}")
_LOCAL_SPLIT = re.compile(r"[._\-+0-9]+")
_PUNCT = re.compile(r"^[^\w]+|[^\w]+$")
NAMES_FILE = OUT / "name_tokens.json"


def _header_lines(raw: bytes) -> list[tuple[str, str]]:
    """Header fields of one message, read without the full MIME parser (fast over half a million files)."""
    head = raw.split(b"\n\n", 1)[0].split(b"\r\n\r\n", 1)[0].decode("utf-8", "replace")
    fields: list[tuple[str, str]] = []
    for line in head.splitlines():
        if line[:1] in (" ", "\t") and fields:
            fields[-1] = (fields[-1][0], fields[-1][1] + " " + line.strip())
        elif ":" in line:
            name, value = line.split(":", 1)
            fields.append((name.strip().casefold(), value.strip()))
    return fields


def name_tokens_from(raw: bytes) -> set[str]:
    tokens: set[str] = set()
    for name, value in _header_lines(raw):
        if name not in NAME_HEADERS:
            continue
        for display, address in getaddresses([value]):
            tokens.update(_TOKEN.findall(display.casefold()))
            local = address.split("@", 1)[0].casefold()
            tokens.update(part for part in _LOCAL_SPLIT.split(local) if len(part) >= 3 and part.isalpha())
        # X-From / X-To in Enron are plain "Name Surname <...>" or Notes-style "Name Surname/HOU/ECT@ECT" lists.
        if name.startswith("x-"):
            tokens.update(_TOKEN.findall(re.sub(r"/[A-Za-z/]+@?[A-Za-z]*", " ", value).casefold()))
    return tokens


def collect_names() -> dict[str, Any]:
    started = time.perf_counter()
    names: Counter[str] = Counter()
    owners: set[str] = set()
    messages = 0
    with tarfile.open(ARCHIVE_ROOT / "enron_mail_20150507.tar.gz", "r:gz") as archive:
        for member in archive:
            parts = member.name.split("/")
            if len(parts) >= 2 and parts[1]:
                owners.update(p for p in parts[1].split("-") if len(p) >= 3)
            if not member.isfile():
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            names.update(name_tokens_from(handle.read(64_000)))
            messages += 1
    enron_messages = messages
    for row in spamassassin() + nazario():
        names.update(name_tokens_from(row["raw"]))
        messages += 1
    names.update(owners)
    return {"names": names, "owners": owners, "enron_messages": enron_messages, "messages": messages,
            "seconds": round(time.perf_counter() - started)}


def common_words(texts: list[str]) -> set[str]:
    counts: Counter[str] = Counter()
    for text in texts:
        counts.update(set(_TOKEN.findall(text)))
    return {word for word, n in counts.items() if n >= COMMON_DOCS}


def name_set(names: Counter[str], common: set[str]) -> set[str]:
    return {token for token in names if token not in common}


def filter_vocabularies(word_vocab: list[str], char_vocab: list[str], train_texts: list[str], names: set[str],
                        name_words: set[str] | None = None) -> tuple[list[str], list[str], dict[str, Any]]:
    """``names``: name tokens that aren't ordinary words. ``name_words``: every token found in a name header, ordinary or not."""
    every_name = names | (name_words or set())

    def personal(term: str) -> bool:
        parts = term.split()
        return any(part in names for part in parts) or (len(parts) == 2 and all(part in every_name for part in parts))

    kept_words = [term for term in word_vocab if not personal(term)]
    # Character n-grams that appear in at least one non-name word of the training texts are kept.
    non_name_grams: set[str] = set()
    seen_words: set[str] = set()
    for text in train_texts:
        for raw_word in text.split():
            if raw_word in seen_words:
                continue
            seen_words.add(raw_word)
            if _PUNCT.sub("", raw_word) not in names:
                non_name_grams.update(char_wb_ngrams(raw_word))
    kept_chars = [gram for gram in char_vocab if gram in non_name_grams]
    stats = {"word_entries_before": len(word_vocab), "word_entries_dropped": len(word_vocab) - len(kept_words),
             "char_entries_before": len(char_vocab), "char_entries_dropped": len(char_vocab) - len(kept_chars)}
    return kept_words, kept_chars, stats


def load_names() -> tuple[set[str], set[str]]:
    """(name tokens that aren't ordinary words, name-header tokens that are also ordinary words)."""
    data = json.loads(NAMES_FILE.read_text(encoding="utf-8"))
    return set(data["name_tokens"]), set(data.get("name_words_also_common", []))


def main() -> None:
    from src.email_detection.training.data import load

    found = collect_names()
    train, cross = load("train"), load("cross_corpus")
    phishing_texts = [text for text, label in zip(train["text"], train["label"], strict=True) if label == "phishing"]
    lingspam_legit = [text for text, label in zip(cross["text"], cross["label"], strict=True) if label == "legitimate"]
    common = common_words(phishing_texts + lingspam_legit)
    names = name_set(found["names"], common)
    OUT.mkdir(parents=True, exist_ok=True)
    also_common = set(found["names"]) & common
    NAMES_FILE.write_text(json.dumps({"name_tokens": sorted(names), "name_words_also_common": sorted(also_common),
                                      "note": "Not committed (data/processed is git-ignored)."}), encoding="utf-8")
    owners_kept_as_words = sorted(found["owners"] & common)
    report = {"enron_messages_read": found["enron_messages"], "messages_read": found["messages"], "name_tokens_found": len(found["names"]),
              "kept_as_ordinary_words": len(found["names"]) - len(names), "name_tokens": len(names), "common_words_reference_docs": len(phishing_texts) + len(lingspam_legit),
              "common_docs_threshold": COMMON_DOCS, "enron_mailbox_owner_tokens": len(found["owners"]),
              "owner_tokens_kept_as_ordinary_words": owners_kept_as_words, "seconds": found["seconds"]}
    write_json(REPORTS / "privacy_names.json", report)
    print(report)


if __name__ == "__main__":
    main()
