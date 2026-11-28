"""The second annotator's sheet: what it accepts, and how agreement is worked out."""

import csv

import pytest

from backend.text import annotation


def sheet(path, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        csv.writer(handle).writerows([["id", "text", "label", "sure", "note"], *rows])
    return path


def test_labels_are_read_and_blank_rows_left_out(tmp_path):
    labels, sure = annotation.read(sheet(tmp_path / "a.csv", [["1", "x", " S ", "n", ""], ["2", "y", "", "", ""], ["3", "z", "g", "", ""]]))
    assert labels == {"1": "s", "3": "g"} and sure["1"] == "n"


def test_a_letter_outside_the_guide_is_refused(tmp_path):
    with pytest.raises(SystemExit, match="Row 2"):
        annotation.read(sheet(tmp_path / "a.csv", [["1", "x", "spam", "", ""]]))


def test_kappa_is_zero_by_chance_and_one_when_the_same():
    assert annotation.kappa(list("sgsg"), list("sgsg")) == 1
    assert annotation.kappa(list("ssgg"), list("sgsg")) == 0
    # Worked by hand: 8 of 10 the same, chance 0.5.
    assert annotation.kappa(list("sssssggggg"), list("ssssgsgggg")) == pytest.approx(0.6)


def test_scam_or_not_counts_only_rows_both_found_clear():
    found = annotation.agreement({"1": "s", "2": "x", "3": "g", "4": "p"}, {"1": "s", "2": "s", "3": "p", "4": "s"})
    assert found["rows"] == 4 and found["rows_where_both_were_clear"] == 3
    assert found["scam_for_one_and_not_the_other"] == 1
    assert found["disagreements"] == ["2", "3", "4"]
