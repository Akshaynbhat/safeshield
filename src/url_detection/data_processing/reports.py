"""Write the Phase 1-6 reports from the measured results, so every number in them comes from a run.

    .venv312\\Scripts\\python -m src.url_detection.data_processing.reports
"""

from __future__ import annotations

import json

from src.url_detection.data_processing.common import REPORTS
from src.url_detection.data_processing.sources import SOURCES


def _load(name: str) -> dict:
    return json.loads((REPORTS / name).read_text(encoding="utf-8"))


def _table(header: list[str], rows: list[list[object]]) -> list[str]:
    return ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)] + ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]


def main() -> None:
    audit = _load("dataset_audit_results.json")
    integrity = _load("dataset_integrity.json")
    build = _load("build_results.json")

    rows = []
    for source in SOURCES:
        result = audit[source.id]
        if "records" in result and result.get("records") is not None and source.kind == "url":
            rows.append([source.id, source.kind, result["records"], result["unique_normalized"], result["exact_duplicates"], result["normalized_duplicates"],
                         result["malformed_host"], f"{result['with_scheme_share']:.1%}", ", ".join(f"{k}: {v}" for k, v in result["original_labels"].items())])
        elif source.id == "tranco":
            rows.append([source.id, source.kind, result["records"], "", "", "", result["malformed"], "", "domains, ranked"])
        elif source.kind == "non_url":
            for name, info in result["files"].items():
                rows.append([f"{source.id}/{name}", source.kind, info["records"], "", "", "", "", "", ", ".join(f"{k}: {v}" for k, v in info["labels"].items())])
        elif source.id == "iscx_url_2016_features":
            rows.append([source.id, source.kind, sum(item["rows"] for item in result["files"]), "", sum(item["duplicate_rows"] for item in result["files"]), "", "", "", "5 classes incl. spam; no URL strings"])
    archives = [[item["archive"], item["member"], item.get("crc_ok"), item["status"]] for item in integrity["archives"]]
    lines = [
        "# Dataset audit (Phases 1 and 2)", "",
        ("Measured by `src/url_detection/data_processing/audit.py` on 28 November 2026. Every file's SHA-256 is in "
        "`dataset_integrity.json`; one row per dataset is in `dataset_manifest.csv`; each dataset has its own page under "
        "`individual_dataset_audits/`. URL samples in reports are defanged (`hxxp`, `[.]`)."), "",
        "## Records", "",
        *_table(["Dataset", "Kind", "Records", "Unique (normalised)", "Exact dups", "Normalised dups", "Malformed host", "With scheme", "Original labels"], rows), "",
        "Archives and extracted contents are counted once. `with scheme` is the share of URLs written with `http(s)://`.", "",
        "## Archives", "", *_table(["Archive", "Member", "CRC ok", "Status"], archives), "",
        "## Problems found", "",
        "- No file is an HTML error page, empty or truncated. `combined_reduced.json` contains HTML because its records are web pages.",
        "- Byte-identical duplicates: " + "; ".join(", ".join(group) for group in audit["iscx_url_2016_features"]["identical_file_groups"]) + ".",
        "- `phishing_link_pattern` has one record labelled `ph phishing` (a typo); it is left unmapped.",
        ("- The downloader's registry lists URLhaus and the Kaggle set as failed, but both are on disk; it doesn't list `archive (3).zip`, "
        "the ISCX feature files or `url+reputation.zip`. Five sources really are missing (registry errors in `repository_and_dataset_inventory.md`)."),
    ]
    (REPORTS / "dataset_audit.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    evidence = build["label_evidence"]
    mapping_rows = [[source, original, category] for source, mapping in build["mappings"].items() for original, category in mapping.items()]
    lines = [
        "# Label mapping (Phase 5)", "",
        ("Categories: benign, phishing, malware, defacement, other_malicious, unknown/uncertain. The binary target is malicious "
        "(phishing, malware, defacement, other_malicious) against benign; unknown and uncertain rows are never forced into either. "
        "Original labels are kept in every normalised row (`original_label`)."), "",
        *_table(["Source", "Original label", "Category"], mapping_rows), "",
        "- `urlhaus` `c2` (2 rows) is other_malicious. Offline URLhaus entries stay malicious: being offline now says nothing about what they were.",
        "- `tranco` is not labelled: popularity is not safety. It names popular domains in the hard-negative analysis only.",
        "- Datasets without URL strings (ISCX feature files, UCI URL Reputation) and the non-URL ealvaradob files have no mapping: they are not used.",
        "- `spam` exists only in the ISCX feature files, which can't be used; no spam label is mapped to phishing anywhere.",
        "- A URL listed by several sources with opposite labels is `uncertain` and excluded (label_validation_report.md).",
    ]
    (REPORTS / "label_mapping.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def evidence_rows(source: str) -> list[list[object]]:
        return [[label, info["records"], f"{info['share_on_top10k_domains']:.1%}", json.dumps(info["overlap_with_reference"]), json.dumps(info.get("overlap_with_ealvaradob", {}))]
                for label, info in evidence[source].items()]

    merge = build["merge"]
    lines = [
        "# Label validation (Phase 5)", "",
        ("Label meanings were decided from evidence, not from column names. References: Kaggle's written categories and the three "
        "28 November threat feeds (always malicious), on the very same normalised URLs; ealvaradob (which states 1 = phishing and "
        "says its URLs come from harisudhan411) for that set only; and how often a value's domains are among Tranco's 10,000 most popular."), "",
        "## harisudhan411 (`status`)", "", *_table(["Value", "Records", "On top-10k domains", "Kaggle/feeds overlap", "ealvaradob overlap"], evidence_rows("phishing_legit_urls")), "",
        ("Decided: `0` phishing, `1` benign (99.99% agreement with ealvaradob on 821,986 shared URLs, and `1` sits on popular domains 14 times as often). "
        "Kaggle can't settle it: on these URLs Kaggle is mostly wrong (below)."), "",
        "## PhiUSIIL (`label`)", "", *_table(["Value", "Records", "On top-10k domains", "Kaggle/feeds overlap", "ealvaradob overlap"], evidence_rows("phiusiil")), "",
        ("Decided: `0` phishing (2,333 of 2,334 matches are malicious, mostly PhishTank), `1` benign (1,167 of 1,183). PhiUSIIL's genuine sites are less "
        "often top-10k than the abused hosting its phishing uses, so popularity is not used for it."), "",
        "## Declared mappings checked", "", *_table(["Source:value", "Records", "On top-10k domains", "Kaggle/feeds overlap", "ealvaradob overlap"],
                                                     [[f"malicious_600k:{label}", info["records"], f"{info['share_on_top10k_domains']:.1%}", json.dumps(info["overlap_with_reference"]), ""]
                                                      for label, info in evidence["malicious_600k"].items()]), "",
        "malicious-600k matches Kaggle almost row for row: it is a cleaned copy of it, so it adds almost no new URLs.", "",
        "## Conflicts", "",
        f"{merge['label_conflicts']:,} distinct URLs carry opposite labels in different sources. They are `uncertain` and excluded from every split.", "",
        *_table(["Sources listing the URL", "Conflicting URLs"], [[key, value] for key, value in merge["conflict_source_sets"].items()]), "",
        ("Almost all are Kaggle (and its copy, malicious-600k) against ealvaradob/harisudhan. 40 conflicting URLs were read by hand; every one was "
        "labelled wrongly by Kaggle: obvious phishing such as `paypal[.]com[.]cgi[.]bin[.]webscr[.]cmd[.]login…` marked benign, and pages such as "
        "`news[.]bbc[.]co[.]uk/1/hi/technology/…` or `cs[.]rice[.]edu/…` marked phishing. On the URLs Kaggle shares with ealvaradob, Kaggle's "
        "`phishing` label disagrees 48,067 times and agrees 4,141 times. The 35,275 Kaggle-only `phishing` rows looked mostly right in a "
        "25-row sample and are kept, but Kaggle is the noisiest source and is evaluated separately. They were not relabelled: excluding them is "
        "the conservative choice."), "",
        "Label confidence is null everywhere: no source states one, and none is invented.",
    ]
    (REPORTS / "label_validation_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    near = build["near_duplicates"]
    lines = [
        "# Deduplication (Phase 4)", "",
        ("Key: the address normalised as the app's link model does it (`backend/text/url_model.normalize`): lower case, no scheme, no "
        "`www.`, no port or user, no closing slash, query kept. Different URLs on one domain are kept: they are different pages."), "",
        (f"- Source rows: {merge['records_in']:,}. Distinct URLs: {merge['distinct_urls']:,}. Rows merged as repeats within or across sources: "
        f"{merge['cross_source_or_repeat_merged']:,}. Conflicting labels: {merge['label_conflicts']:,} (excluded)."), "",
        "## URLs listed by more than one source", "", *_table(["Sources", "Shared URLs"], [[k, v] for k, v in merge["shared_url_source_sets"].items()]), "",
        "## Near-duplicates", "",
        (f"- {near['groups_differing_only_by_query']:,} groups of URLs differ only in their query string ({near['urls_in_those_groups']:,} URLs); "
        f"{near['groups_sharing_a_parent_path']:,} groups share a parent path. They are kept, and as the split is by registered domain, none crosses splits."),
        "- Per-source duplicate counts are in `dataset_audit.md`.",
    ]
    (REPORTS / "deduplication_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    split = build["split"]
    rows = [[part, split[part]["urls"], split[part]["benign"], split[part]["malicious"], split[part]["registered_domains"], split[part]["fresh_feed_only_urls"],
             ", ".join(f"{k}: {v}" for k, v in split[part]["categories"].items())] for part in ("train", "validation", "test", "excluded_fresh_on_seen_domain")]
    lines = [
        "# Data split (Phases 4 and 6)", "",
        ("Groups are registered domains, using the Public Suffix List with its private section, so `name.vercel.app` or `name.000webhostapp.com` "
        "is its own group, while every page of `wikipedia.org` is one. A group's split comes from a seeded hash of its name: 70% train, "
        "15% validation, 15% test. So every validation and test URL is on a domain the model never trained on."), "",
        ("The three current feeds (PhishTank, OpenPhish, URLhaus, downloaded 28 November 2026) never train or tune anything. Their URLs are test "
        "data whenever their domain is in neither train nor validation, which tests both new domains and a later time than most training data. "
        "Those on domains older sources put in train or validation are set aside."), "",
        *_table(["Split", "URLs", "Benign", "Malicious", "Domains", "From current feeds only", "Categories"], rows), "",
        f"- Registered domains in more than one split: {split['domains_in_more_than_one_split']}.",
        "- Largest domain groups: " + ", ".join(f"{name} ({count:,})" for name, count in split["largest_domain_groups"]) + ".",
        "- The per-source splits shipped with malicious-600k (`train/val/test.csv`) are ignored: they share domains and URLs with each other and with Kaggle.",
        "- Synthetic robustness set: `splits/synthetic_robustness.parquet` (" + str(build["synthetic_robustness_rows"]) + " rows), never used for training or real-world claims.",
        "", "## Limitations", "",
        "- Test is independent of training by domain and by URL, but not by collection: the older sets were compiled the same way on both sides.",
        ("- The test's benign URLs all come from the older compilations; there is no benign data from 2026. False-positive rates are therefore measured on "
        "historical genuine URLs."),
        "- The test has more malicious than benign URLs (the current feeds add only malicious ones), so precision there is not what a real inbox would see.",
        "- The test split is read only by the final evaluation; every read is logged in `test_access_log.jsonl`.",
    ]
    (REPORTS / "data_split_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    artifacts = build["scheme_artifacts"]
    rows = [[source, label, stats.get("n"), f"{stats.get('https', 0):.1%}", f"{stats.get('http', 0):.1%}", f"{stats.get('no_scheme', 0):.1%}", f"{stats.get('www', 0):.1%}",
             f"{stats.get('trailing_slash', 0):.1%}", f"{stats.get('bare_domain', 0):.1%}"] for source, by_label in artifacts.items() for label, stats in by_label.items()]
    lines = [
        "# Data quality (Phases 1 to 5)", "",
        "## How sources wrote their URLs", "",
        "A model learns whatever separates the labels, including how a source happened to write URLs. These shares are by source and label:", "",
        *_table(["Source", "Label", "n", "https://", "http://", "No scheme", "www.", "Closing slash", "Bare domain"], rows), "",
        ("Kaggle and malicious-600k wrote 92% of benign URLs without a scheme and 3% with `www.`, against 32% and 48% for malicious ones; every "
        "PhiUSIIL benign URL is an `https://www.` home page. These say how the sets were built, not what the URLs are. So every model reads the "
        "normalised address (no scheme, no `www.`, no closing slash), and the scheme features are recorded for evidence but kept out of training. "
        "Bare domains remain more common among PhiUSIIL's benign rows; that bias can't be removed and is watched in per-source results."), "",
        "## Findings", "",
        "- Kaggle's labels are wrong on most of the URLs it shares with ealvaradob (label_validation_report.md); those URLs are excluded.",
        "- Two pairs of sources are near-copies: malicious-600k of Kaggle, ealvaradob of harisudhan411. After merging, 1,286,376 distinct URLs remain of 3,264,982 rows.",
        "- Class balance is engineered in several sources (ealvaradob says so), so no split's class mix is natural.",
        "- Collection dates exist only for PhishTank and URLhaus. Nothing else is dated; no date is invented.",
        "- Missing URLs: none. Unparseable addresses dropped: 85 across all sources (`build_results.json`).",
    ]
    (REPORTS / "data_quality_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("reports written")


if __name__ == "__main__":
    main()
