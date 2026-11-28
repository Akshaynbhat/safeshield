"""Undo the disguises that hide a message's words from the rules and the model, before they read it.

On 26 November 2026 the stress campaign (evaluation/stress/reports/EVAL-A_text.md) found that:
  * Cyrillic lookalike letters turned 54% of flagged scams Low
  * letters spaced out or dotted, 42% and 15%
  * zero-width spaces, 17%, and could hide a request so that a 0.95 score read Low
  * capitals and leetspeak raised 12 and 14 of 23 genuine messages to Moderate

``for_reading`` is used only for reading the words: the rules, the model and their quotes. Links are found and judged in
the text as sent, so a lookalike letter in a domain still counts against it (links.py).
"""

from __future__ import annotations

import re
import unicodedata

# Never part of a word, in any script.
_INVISIBLE = re.compile("[\u00ad\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
# Joiners shape Indian scripts, so they go only where they touch a Latin letter.
_LATIN_JOINER = re.compile("(?<=[A-Za-z])[\u200c\u200d]|[\u200c\u200d](?=[A-Za-z])")
_LOOKALIKES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ѕ": "s", "ԁ": "d", "һ": "h", "ј": "j",
    "ո": "n", "ɡ": "g", "ⅼ": "l", "ı": "i", "ʟ": "l", "ο": "o", "α": "a", "ν": "v", "ρ": "p", "κ": "k", "τ": "t",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "У": "Y", "Ѕ": "S", "І": "I", "Ј": "J", "Α": "A", "Β": "B", "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M",
    "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Υ": "Y", "Ζ": "Z",
}
_FOLD = str.maketrans(_LOOKALIKES)
_WORD = re.compile(r"[^\W\d_]+", re.UNICODE)
_LATIN = re.compile("[A-Za-z]")
# 0, 1, 3 or $ after a letter and before a lower-case letter, as in "acc0unt" or "ver1fy", in a word-like token: at least
# 3 letters, at most 2 such characters and no other digit, so codes such as "S1NH031347004" or "Tide5kg" are left alone. "@" is left alone: it separates UPI handles.
_TOKEN = re.compile(r"[A-Za-z0-9$]+")
_LEET = re.compile(r"(?<=[A-Za-z])[013$]+(?=[a-z])")
_LEET_MAP = str.maketrans({"0": "o", "1": "i", "3": "e", "$": "s"})
# Single letters with the same separator between each: four or more with spaces ("y o u r"), so chat such as "u r a" is
# left alone, and three or more with dots or dashes ("S.e.n.d", "b-l-o-c-k").
_SPACED = re.compile(r"(?<![A-Za-z])(?:[A-Za-z]( )[A-Za-z](?:\1[A-Za-z]){2,}|[A-Za-z]([.\-_*])[A-Za-z](?:\2[A-Za-z])+)(?![A-Za-z])")


def _fold_word(match: re.Match[str]) -> str:
    word = match.group(0)
    if not any(char in _LOOKALIKES for char in word):
        return word
    # Mixed with Latin letters, or made only of lookalikes: a disguise. A real Russian or Greek word has other letters.
    if _LATIN.search(word) or all(char in _LOOKALIKES for char in word):
        return word.translate(_FOLD)
    return word


def _unleet(match: re.Match[str]) -> str:
    token, text = match.group(0), match.string
    letters = sum(char.isalpha() for char in token)
    swapped = sum(char in "013$" for char in token)
    if letters < 3 or not 0 < swapped <= 2 or any(char in "2456789" for char in token):
        return token
    # Codes are capitals ("CS10K"), and addresses and handles touch these characters ("bit.ly/3in3oVe").
    if not any(char.islower() for char in token):
        return token
    before = text[match.start() - 1] if match.start() else " "
    after = text[match.end()] if match.end() < len(text) else " "
    if before in "/.@_-" or after in "/.@_-":
        return token
    return _LEET.sub(lambda inner: inner.group(0).translate(_LEET_MAP), token)


def for_reading(text: str) -> str:
    """The text with disguises undone, for the rules and the model. Never for judging a link's address."""
    text = unicodedata.normalize("NFKC", text)
    text = _LATIN_JOINER.sub("", _INVISIBLE.sub("", text))
    text = _WORD.sub(_fold_word, text)
    text = _TOKEN.sub(_unleet, text)
    return _SPACED.sub(lambda match: match.group(0).replace(match.group(1) or match.group(2), ""), text)
