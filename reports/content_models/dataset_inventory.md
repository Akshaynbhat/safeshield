# Email and website HTML datasets: inventory

The folder is `SafeShield_Email_HTML_Datasets/`, inside the repository and git-ignored; the brief placed it in
`Downloads/`. Inspected on 28–29 November 2026.

- Every file was read as data with `python -I`, and nothing in the folder was run.
- Archives were listed or streamed in place, and none was modified.
- **Total: 6.1 GB, 1,745 files.**

## Email

| Item | What it actually is | Usable samples | Labels | Used for |
|---|---|---:|---|---|
| `Email/Nazario/` (`phishing-2015`…`phishing-2025`, `phishing0/1/2.mbox`) | Raw mbox phishing mail, 2004–2025, hand-classified by J. Nazario, CC-BY-4.0 | 5,751 (8 housekeeping records dropped) | phishing | Train, validation, test |
| `Email/SpamAssassin/*.tar.bz2` (9 archives) | Raw RFC 822 mail, 2002–2005 | 6,951 ham + 3,794 spam read; duplicates across the 2002 and 2003 releases merged | easy_ham, hard_ham, spam | Ham: train, validation, test. Spam: evaluation only |
| `enron_mail_20150507.tar.gz` (443 MB) | Raw Enron maildir, 1999–2002 | 7,414 sampled (4.5%, by path hash) | none (corporate mail) | Legitimate: train, validation, test |
| `Email/lingspam_public.tar.gz` | Ling-Spam, `bare` version: pre-processed lower-case text with subject, no headers | 2,412 legitimate + 481 spam | legit, spam | Cross-corpus check only |
| `Email/PhishingEmailCuratedDatasets_Cleaned/` | 181,907 rows of 53 numeric features (`.npy`/`.npz`), plus metadata with subject and sender. **No body text** | 0 for this pipeline | "phishing" includes TREC and CEAS spam | Not used: no raw email, its features can't be computed from new mail, and its spam is labelled phishing |
| `Email/Fraudulent_Email_Corpus/` | **Empty folder** | 0 | | Not available |
| `Email/Cyber_Sakhi/` | A Next.js application repository (SIH-2024), **not a corpus**. Its `DATASET.md` describes CSVs it downloads at build time, which aren't present; `docs/datasets/*.jsonl` are 500-row samples of a URL-features dataset | 0 | | Not used |
| `Email/*_SOURCE_PAGE.html` (Enron, Nazario, SpamAssassin) | Saved web pages describing the sources | | | Provenance only |
| Enron and Ling-Spam (asked about in the brief) | Both **are** present (above) | | | Used as described |

## Website HTML

| Item | What it actually is | Usable samples | Used for |
|---|---|---:|---|
| `Website_HTML/PhreshPhish/data/` | **Empty**: the dataset card says the Parquet files hold the HTML, but none were downloaded | 0 | |
| `Website_HTML/PhreshPhish/benchmark/` | Lists of SHA-256 sample IDs only: `benign.txt` 90,262, `phish.txt` 28,476, 975 low-base-rate benchmarks in 5 folders. **No HTML, no URLs** | 0 directly | Documented. Benchmarks are subsets of PhreshPhish's test split, which wasn't fully downloaded |
| `Website_HTML/PhreshPhish_download/` (added 29 Nov with the owner's approval) | 8 of PhreshPhish's 77 Parquet files from huggingface.co/datasets/phreshphish/phreshphish (CC-BY-4.0): `train-005/016/027/038/049`, `test-004/011/018`; 3.9 GB. Fields: sha256, url, html, label, target, date, lang | 71,846 pages (45,966 train-part, 25,880 test-part) | Train, validation, test |
| `phish_discovery_database-…zip` (710 MB) | Phishpedia project data: per-site `shot.png` screenshots, `info.txt` URLs, some `html.txt`; `PHISHPEDIA/data.zip` (6,813 entries) is **password-protected** by its publishers | 20 unique phishing pages (unencrypted folders) | Hard positives, evaluation only. The encrypted archive was not opened |
| `targetlist_fit.tar` (258 MB) | Phishpedia's brand target list: 3,675 logo images and 181 `homepage_html.txt` brand homepages | 181 genuine brand homepages | Hard negatives (genuine branded and login-heavy sites), evaluation only |
| `safeshield_url_dataset_downloader/…/ealvaradob_phishing/webs.json` (from the URL work) | 15,756 labelled HTML pages (10,264 genuine, 5,492 phishing), no URLs or dates | 15,756 | Cross-dataset check only (no address means no domain grouping) |
| `Unconfirmed 145457.crdownload` (379 MB) | An **unfinished download of a personal AI-chat export** (`conversations-000.json` …), not a dataset | | **Not read and not used.** It is private data; the owner may want to move or delete it |
| `SafeShield_Dataset_Inventory.txt`, `reports/*.log` | The downloader's own inventory and git logs | | Cross-checked |

## Screenshots versus HTML

Phishpedia is a visual detector: its data is screenshots and logos. Its screenshots weren't used, because this is a
static HTML model.

## Not available, and why it matters

- **No recent legitimate email.** Legitimate mail is 1999–2003 (Enron, SpamAssassin), while phishing runs to 2025.
- **No modern HTML newsletters among the legitimate mail.** Only 1.3% of it is HTML, against 94% of the phishing.
- **No non-English legitimate email.**
- **Only 8 of PhreshPhish's 77 files were downloaded.** The rest (about 33 GB) can be added later with the same build
  script.
