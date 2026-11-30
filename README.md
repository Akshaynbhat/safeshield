# SafeShield: scam, phishing and fraud detection system for India

SafeShield checks a suspicious **SMS, WhatsApp message, email, link or payment request**. You get:
- a result: **Safe**, **Suspicious** or **Potentially fraudulent**;
- a risk level and score;
- the warning signs, with the exact words or link parts that raised them;
- what to do next.

Every check is saved, and users and administrators each have a dashboard of results.

Results are signals for a person to review, not proof. Users see the result at once. Their feedback goes to an
administrator to verify, and only verified samples that an administrator approves for training can reach a future
model.

There are three ways to use it, all talking to the same SafeShield server:

| Where | What it does | Section |
|---|---|---|
| **Web dashboard** | Paste or upload a message, email, link or saved web page, and see the result | [Run it](#run-it) |
| **Gmail extension** (Chrome) | Checks each email you open in Gmail and shows its risk beside it | [Gmail extension](#gmail-extension) |
| **Android app** | Checks each SMS (and Google Messages RCS chat) as it arrives, and alerts you when it's risky | [Android app](#android-app-real-time-sms) |

**Live Link**: https://safeshield-rho.vercel.app/

**Contents:**
- [What the problem statement asks, and where it is](#what-the-problem-statement-asks-and-where-it-is)
- [Run it](#run-it)
- [Accounts and administrators](#accounts-and-administrators)
- [Gmail extension](#gmail-extension)
- [Android app (real-time SMS)](#android-app-real-time-sms)
- [Models](#models)
- [Datasets, and how to download them](#datasets-and-how-to-download-them)
- [Accuracy](#accuracy)
- [Tests](#tests)
- [Project layout](#project-layout)
- [Licences and attribution](#licences-and-attribution)

---

## What the problem statement asks, and where it is

The brief is in [docs/PROBLEM_STATEMENT.md](docs/PROBLEM_STATEMENT.md).

| Asked | Where |
|---|---|
| Classify SMS, email and URLs as Safe, Suspicious or Potentially fraudulent | The **Check** page (a tile each for SMS, email, links and payment requests), the Gmail extension and the Android app |
| Identify suspicious phrases and URL indicators | **Warning signs** on each result, with the words and where they were found. Link checks cover short links, lookalike domains, redirects and the domain's age |
| An explainable risk score | The score on a scale, with the 2 or 3 key reasons. **What each check read** shows every check's own number |
| Keep analysis history | Every check is saved. Users see theirs in **My results**; administrators see every case |
| Show results in a dashboard | **My results** for users; **Overview** and **Cases** for administrators |
| *Stretch:* combine text and URL/domain features | One risk score from the wording model, scam rules, link and URL models, the email sender check and the AI reading |
| *Stretch:* admin feedback, correct or incorrect | Users mark a result correct or incorrect; an administrator verifies it in **Admin → Feedback queue** |
| *Stretch:* false positives and false negatives | **Admin → Evaluation**: precision, recall, F1, false positive and false negative rates, and confusion matrices |

**Beyond the brief:**

| Feature | Where |
|---|---|
| **QR code pictures** | Drop a photo or screenshot of a QR code on the Check page. It is read in the browser (jsQR) and never uploaded or paid. A UPI code goes through the UPI rules (personal ID posing as a bank, "pay to receive", fee first); a link goes through the link checks |
| **How this scam usually goes** | On a result with warning signs: the four usual steps of that kind of scam (bait, pressure, ask, what happens next), with the steps this message was seen doing marked and quoted. Never shown on a result with no warning sign |
| **Read it aloud** | A button on each result reads the verdict, the reasons and what to do, with the device's own voice. Nothing is sent anywhere |
| **CSV export** | **My results → Download CSV**: every result the filters match, with masked previews. Cells a spreadsheet would run as formulas are written as text |
| **PDF report** | **Download PDF** on each result |

More detail: [docs/MAPPING.md](docs/MAPPING.md) and [docs/PROBLEM_STATEMENT_COMPLIANCE.md](docs/PROBLEM_STATEMENT_COMPLIANCE.md).

---

## Run it

**To put it online** (API on Render, dashboard on Vercel), follow [docs/DEPLOY.md](docs/DEPLOY.md).

**You need:** any Python 3 and Node 18 or later. Windows is what the team uses; the commands below are PowerShell.

**One command**, from this folder:

```powershell
python tools/start_demo.py
```

**The first time,** it asks once (yes or no) and then sets everything up (`tools/setup.py`):
1. installs `uv` if it's missing;
2. creates `.venv312` with Python 3.12;
3. installs the pinned packages, with PyTorch's GPU build when an NVIDIA GPU is found;
4. installs every model (`src/download_models.py`);
5. installs the dashboard's packages.

This takes a while once, mostly downloading about 4 GB.

**Every later start** checks the models in a second or two. If one is missing or damaged, it lists it and asks yes or no
before installing it, then starts the app.

What it looks like on a fresh clone. Both images were captured from a real terminal, with the folder path shortened:

![First start of a fresh clone: one yes-or-no question before anything is installed](docs/images/setup_first_run.png)

![A later start with models missing: each is listed with its size, then one yes-or-no question](docs/images/setup_missing_models.png)

| | Address |
|---|---|
| Dashboard | http://localhost:5183 |
| API | http://localhost:8010 (its map is at http://localhost:8010/docs) |

The same steps by hand, and how to retrain each model: [SETUP.md](SETUP.md).

### Optional: the contextual AI reading (Nemotron)

The AI reading needs an API key, which is **never committed**. Put these in a `.env` file in this folder (copy
`.env.example`):

```ini
CONTEXTUAL_AI_PROVIDER=openai
CONTEXTUAL_AI_API_KEY=your-key-here
```

Without a key, that reading is skipped and everything else still works.

---

## Accounts and administrators

Accounts, results and feedback live only in `cases.db` on the machine that runs the server. It is never committed
(`*.db` is git-ignored), and passwords are stored only as scrypt hashes.

**Make an administrator.** Sign up in the dashboard, then run:

```powershell
.venv312\Scripts\python -m backend.api.app.auth grant-admin you@example.com
```

**Or make the sample administrator, for a local demo.** Its address is `admin@123.example` and its password is
`adminadmin`. That password is public, so never use it on a server other people can reach:

```powershell
.venv312\Scripts\python -m backend.api.app.auth seed-demo-admin
```

How feedback is reviewed and approved for training: [docs/REVIEW_AND_FEEDBACK.md](docs/REVIEW_AND_FEEDBACK.md).

---

## Gmail extension

A Chrome extension (in `extension/`) that checks each email you open in Gmail and shows its risk in a card beside it.

**What it reads:**
- the email with its headers, from Gmail's "Show original";
- the receiving mail server's records (DMARC, DKIM and SPF), so the sender check can confirm a real bank or catch a
  forged one.

The email goes only to your own SafeShield server (http://localhost:8010 by default).

**Install it:**
1. Start SafeShield (see [Run it](#run-it)).
2. In Chrome, open `chrome://extensions` and turn on **Developer mode**.
3. Click **Load unpacked** and choose the `extension` folder.
4. Open Gmail and open an email. The SafeShield card appears beside it.

The server address and other settings are on the extension's **Options** page. More: [extension/README.md](extension/README.md).

---

## Android app (real-time SMS)

An Android app checks each SMS **as it arrives** on the phone and posts a notification when one looks risky. It
sends each new message to the same SafeShield server, so the result, warning signs and history are the same as on the
dashboard.

| | |
|---|---|
| Download | [`SafeShield-v1.0.apk`](https://github.com/bhuvanbapat/SafeShield/releases/download/android-app-v1.0/SafeShield-v1.0.apk) (17.7 MB), from the GitHub Release [`android-app-v1.0`](https://github.com/bhuvanbapat/SafeShield/releases/tag/android-app-v1.0). Signed with the Android debug certificate, for testing and demos. SHA-256 `419ae168b4ce2906eb8f14634bea216f834996b1421323d57a9316f74a44f8a7` |
| Package and version | `com.safeshield.app`, version 1.0 |
| Android | 8.0 or later (API 26); built for Android 14 (API 34) |
| Built with | Kotlin and Jetpack Compose; Retrofit and OkHttp for the server, Room for local history, WorkManager for background checks |
| Source code | Not in this repository |

### What it does

- **Live SMS check.** It listens for incoming SMS with Android's `SMS_RECEIVED` broadcast, the same one any approved
  app can receive. It doesn't replace your SMS app, which keeps working as usual.
- **RCS chats.** With notification access turned on, it also checks Google Messages RCS chats, so your contacts don't
  have to turn RCS off.
- **Alerts.** It shows a "Suspicious SMS" or "Potentially fraudulent SMS" notification with the result.
- **Results and history.** You can open a full result, with key reasons, warning signs and each check's reading.
  Past checks are listed in History.
- **Account and admin.** You can sign in, give feedback, and, as an administrator, see the overview and the evaluation
  page and review feedback.
- **Pause anytime.** Turning protection off stops all SMS checking and background work at once.

### Permissions it asks for

| Permission | Why |
|---|---|
| `RECEIVE_SMS`, `READ_SMS` | To see a new SMS when it arrives |
| Notification access | To read Google Messages RCS chats (optional) |
| `POST_NOTIFICATIONS` | To alert you |
| `INTERNET`, `ACCESS_NETWORK_STATE` | To reach your SafeShield server |
| `FOREGROUND_SERVICE`, `WAKE_LOCK`, `RECEIVE_BOOT_COMPLETED` | To keep checking in the background and after a restart |

**Privacy.** It checks only messages that arrive while protection is on. It doesn't scan your inbox or upload old
conversations. Messages go only to the server address you set in the app.

### Connect it to your server

The phone must reach the computer running SafeShield. On the same Wi-Fi:

1. **Find your computer's address.** Run `ipconfig` and note the IPv4 address, for example `192.168.1.50`.
2. **Turn on accounts,** because the server only answers other devices when sign-in is required. In `.env`:
   ```ini
   AUTH_REQUIRED=true
   AUTH_COOKIE_SECURE=false
   ```
   `AUTH_COOKIE_SECURE` must stay `false` while the phone uses plain `http://`, or the app can't stay signed in.
3. **Start the API so other devices can reach it.** By default it listens only to this computer:
   ```powershell
   .venv312\Scripts\python -m uvicorn backend.api.app.main:app --host 0.0.0.0 --port 8010 --env-file .env
   ```
   If Windows Firewall asks, allow it on **private** networks only.
4. **Point the app at the server.** In the app's server settings, set the base URL to `http://192.168.1.50:8010/`,
   using your own address. On the Android emulator, use `http://10.0.2.2:8010/`.
5. **Sign in, then turn on SMS Protection.** Sign in with your SafeShield account, turn protection on, and allow the
   SMS and notification permissions.

### Install the APK

1. Download [`SafeShield-v1.0.apk`](https://github.com/bhuvanbapat/SafeShield/releases/download/android-app-v1.0/SafeShield-v1.0.apk) and copy it to the phone.
2. Open it and allow **Install unknown apps** for your file manager.

Android treats `RECEIVE_SMS` as a restricted permission. It works on a test phone with a sideloaded build, but an app on
Google Play needs Google's approval for it.

---

## Models

Every model the app uses, where it comes from, and what it's for. Each file is checked by SHA-256 before it's used,
and a file that doesn't match is never kept.

| Model | Used for | Size | How it arrives |
|---|---|---:|---|
| Email model `email-tfidf-svm-private-2026.11.30` (default) | Email phishing reading | 2.3 MB | **In the repository** (`models/email_detection/`) |
| Email model `email-tfidf-svm-private-2026.11.29` | The version before; `EMAIL_CLASSIFIER_VERSION` switches back to it | 2.2 MB | **In the repository** |
| URL classifier `url-charlr-2026.11.28` | Link risk from the address | 5.2 MB | **In the repository** (`models/url_detection/`) |
| Website HTML model `html-hybrid-2026.11.29` | Pasted or uploaded web pages | 8.0 MB | **In the repository** (`models/html_detection/`) |
| Older URL model and host-name model | Links on popular sites and platforms; host names | 3.0 MB | **In the repository** (`backend/text/`) |
| Trained scam-message model (MuRIL, 17 Indian languages) | SMS, WhatsApp and message text | 463 MB | Downloaded once, after a yes, from GitHub Release `scam-classifier-in-2026.11.25` |
| `dslim/bert-base-NER` | Names, places and organisations in claims | 414 MB | Downloaded once, after a yes, from Hugging Face (pinned revision) |
| `all-MiniLM-L6-v2` and `DeBERTa-v3-base-mnli-fever-anli` | Checking claims against sources | 451 MB | Downloaded once, after a yes, from Hugging Face (pinned revisions) |

**Check or install the models yourself:**

| To | Run |
|---|---|
| See what's installed, without downloading | `.venv312\Scripts\python -m src.download_models --list` |
| Install whatever is missing | `.venv312\Scripts\python -m src.download_models` |

If a download fails (offline, say), the app still starts. The part that needs the missing model says it's unavailable
instead of guessing.

Not shipped: `email-tfidf-svm-2026.11.29`, because its vocabulary holds fragments of people's names.

---

## Datasets, and how to download them

**You don't need any dataset to run the app.** Datasets are only for retraining or measuring a model.

**Where they go.** Every dataset stays on your own computer, under `local_data/` or the dataset folders named below. All
of these are git-ignored, so **no message, email, page or link text is ever committed**. What is committed: the
scripts, pinned revisions, file hashes, labels (keyed by a hash of the text) and result counts.

Full details, with counts and known weaknesses: [docs/DATASETS.md](docs/DATASETS.md).

### 1. Messages (SMS and WhatsApp): the scam-message model

**Download them.** One command fetches and cleans every source at a pinned commit, finds near-duplicates and splits
them into development and final halves. It needs scikit-learn and takes about 2 minutes:

```powershell
.venv312\Scripts\python -m backend.text.collect_indian_messages
```

It saves to `local_data/datasets/indian_messages/`.

| Dataset | What it is | Licence |
|---|---|---|
| [IMC 2025 smishing reports](https://github.com/reportsmishing/Smishing-Dataset-IMC25) (Agarwal et al.) | Public reports of suspicious SMS, 2017 to 2023, masked by the authors; 8,468 Indian rows | CC BY 4.0 |
| IIIT-Delhi 2011 (Yadav et al.), [public copy](https://github.com/princebari/-SMS-Spam-Classification-on-Indian-Dataset-A-Crowdsourced-Collection-of-Hindi-and-English-Messages) | 2,000 SMS from 43 people in India | Not stated: local use only |
| [junioralive india-spam-sms](https://github.com/junioralive/india-spam-sms-classification) | Indian SMS contributed by users, about 2021 to 2024 | MIT |
| [paulpriyam spamTransliteration](https://github.com/paulpriyam/spamTransliteration) | One person's SMS, 2016 to 2018 | Not stated: local use only |
| [PennyWise tracker](https://github.com/sarim2000/pennywiseai-tracker) issues and tests | Real wording of Indian bank alerts, values masked | AGPL-3.0: local use only |

**Also used to train the model.** These are fetched automatically at a pinned revision when you train:

| Dataset | What it is | Licence |
|---|---|---|
| [rasheq/scam-shield-sms](https://huggingface.co/datasets/rasheq/scam-shield-sms) | IMC 2025 plus Mishra and Soni, mostly English | CC BY 4.0 |
| [Ridham115/indian-scam-sms-synthetic-audited](https://huggingface.co/datasets/Ridham115/indian-scam-sms-synthetic-audited) | **LLM-written** Indian SMS in English, Hindi and mixed; never counted as real | CC BY 4.0 |

**Optional extra training rows.** Two cleaned sources from
[sidzzz07/scamshield-dataset](https://huggingface.co/datasets/sidzzz07/scamshield-dataset) (MIT), treated as synthetic
and training-only:

```powershell
.venv312\Scripts\pip install datasets
.venv312\Scripts\python -m backend.text.prepare_scamshield_hf --version v1
```

**Build versioned training collections** (hard negatives, hard positives, ambiguous cases) from the development half:

```powershell
.venv312\Scripts\python -m backend.text.prepare_datasets --version v1
```

### 2. Links: the older URL model

Addresses only: no page is ever opened. This saves to `local_data/datasets/urls_real/`:

```powershell
.venv312\Scripts\python -m backend.text.collect_url_data
```

| Dataset | What it is | Licence |
|---|---|---|
| [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) | Phishing and genuine page addresses, July 2024 to December 2025 | CC BY 4.0 |
| [Common Crawl](https://commoncrawl.org/) index, November 2026 | Random genuine pages, including login pages and `.in` sites | Common Crawl terms |
| [PhishTank](https://phishtank.org/) | Verified phishing reports | Free with attribution |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Active phishing links | MIT |
| [OpenPhish](https://openphish.com/) community feed | Current phishing links; never trained on | Feed terms |

**Popular domains,** where the URL model's score isn't counted, come from the [Tranco list](https://tranco-list.eu/),
pinned by its list ID:

```powershell
.venv312\Scripts\python -m backend.text.build_popular_domains
```

### 3. URLs: the dedicated URL classifier (`src/url_detection`)

These files are downloaded by hand into `safeshield_url_dataset_downloader/` (git-ignored). The exact file names and
folders each one needs are in `src/url_detection/data_processing/sources.py`.

| Dataset | Licence | How it's used |
|---|---|---|
| [Malicious URLs dataset](https://www.kaggle.com/datasets/sid321axn/malicious-urls-dataset) (Kaggle) | CC0 | Training and test |
| [Phishing and legitimate URLs](https://www.kaggle.com/datasets/harisudhan411/phishing-and-legitimate-urls) (Kaggle) | Not stated | Training and test |
| [malicious-600k](https://huggingface.co/datasets/bgspaditya/malicious-600k) (Hugging Face) | MIT | Training and test |
| [PhiUSIIL Phishing URL dataset](https://archive.ics.uci.edu/dataset/967) (UCI) | CC BY 4.0 | Training and test |
| [ealvaradob phishing dataset](https://huggingface.co/datasets/ealvaradob/phishing-dataset) (Hugging Face) | Apache-2.0 | URL part for training; web pages as a check |
| [PhishTank online-valid feed](https://data.phishtank.com/data/online-valid.csv) | Free with attribution | Training and test |
| [OpenPhish feed](https://openphish.com/feed.txt) | Feed terms | Test |
| [URLhaus recent URLs](https://urlhaus.abuse.ch/downloads/csv_recent/) | CC0 | Malware links |
| [Tranco top 1M](https://tranco-list.eu/) | Tranco terms | Naming popular domains only |
| [Phishing Link Pattern dataset](https://huggingface.co/datasets/darkknight25/Phishing_Link_Pattern_Dataset) | MIT | Synthetic robustness check only |

**Two Hugging Face sets can be fetched with the `hf` command:**

```powershell
.venv312\Scripts\pip install -U huggingface_hub
hf download bgspaditya/malicious-600k --repo-type dataset --local-dir safeshield_url_dataset_downloader\datasets\raw\urls\malicious\malicious_600k
hf download ealvaradob/phishing-dataset --repo-type dataset --local-dir safeshield_url_dataset_downloader\datasets\raw\urls\mixed\ealvaradob_phishing
```

**Then audit, build, train and evaluate:**

```powershell
.venv312\Scripts\python -m src.url_detection.data_processing.audit
.venv312\Scripts\python -m src.url_detection.data_processing.build
.venv312\Scripts\python -m src.url_detection.training.train
.venv312\Scripts\python -m src.url_detection.training.evaluate
```

### 4. Emails: the email model (`src/email_detection`)

These are downloaded by hand. Put them in git-ignored folders inside this repository, exactly as below:

```text
SafeShield_Email_HTML_Datasets/
  enron_mail_20150507.tar.gz          Enron corpus
  datasets/Email/
    Nazario/                          phishing-2015 … phishing-2025, phishing0/1/2.mbox
    SpamAssassin/*.tar.bz2            the public corpus archives
    lingspam_public.tar.gz            Ling-Spam
SafeShield_Email_Datasets_New/
  Phishing_Pot/email/*.eml
  CW-L_Email_Corpus/submissions/email/*.eml
  PhishMMF/*.zip
  Dror_Rabin/data/*.parquet
  IBM/data/*.parquet
  E-PhishLLM/ephishLLM.json
```

| Dataset | What it is | Licence | How it's used |
|---|---|---|---|
| [Nazario phishing corpus](https://monkey.org/~jose/phishing/) | Raw phishing mail, 2004 to 2025 | CC BY 4.0 | Training and test |
| [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/) | Raw mail, 2002 to 2005 | Its own terms | Genuine mail for training; its spam for evaluation only |
| [Enron email corpus](https://www.cs.cmu.edu/~enron/) | Corporate mail, 1999 to 2002, sampled; names removed | Public | Genuine mail |
| Ling-Spam | Pre-processed mail | Its own terms | Cross-corpus check only |
| [Phishing Pot](https://github.com/rf-peixoto/phishing_pot) | Honeypot phishing `.eml`, 2019 to 2026 | **CC BY-NC 4.0: non-commercial only** | Training (default model) |
| CW-L, PhishMMF (CEAS 2008 and SpamAssassin ham), Dror Rabin (CEAS 2008), IBM, E-PhishLLM | Second batch: see the report below | MIT, CC BY 4.0 or not stated | Genuine mail, or set aside with a reason |

What each source holds, and why some were set aside:
- [reports/content_models/dataset_inventory.md](reports/content_models/dataset_inventory.md) for the first batch;
- [reports/email_pipeline_v2/EMAIL_CONTINUED_TRAINING_REPORT.md](reports/email_pipeline_v2/EMAIL_CONTINUED_TRAINING_REPORT.md), section 3, for the second.

**Then build, train and evaluate.** The privacy step removes people's names from the vocabulary before training:

```powershell
.venv312\Scripts\python -m src.email_detection.data.build
.venv312\Scripts\python -m src.email_detection.training.privacy
.venv312\Scripts\python -m src.email_detection.training.train
.venv312\Scripts\python -m src.email_detection.training.evaluate
```

**Continue training on the second batch:**

```powershell
.venv312\Scripts\python -m src.email_detection.data.build_new
.venv312\Scripts\python -m src.email_detection.training.continue_train
.venv312\Scripts\python -m src.email_detection.training.compare --new email-tfidf-svm-private-2026.11.30
```

### 5. Web pages: the website HTML model (`src/html_detection`)

The pages come from [PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish) (CC BY 4.0). The model was
built from 8 of its 77 Parquet files (3.9 GB): `train-005`, `016`, `027`, `038`, `049` and `test-004`, `011`, `018`.

**Download them:**

```powershell
.venv312\Scripts\pip install -U huggingface_hub
hf download phreshphish/phreshphish --repo-type dataset --include "data/train-005*" "data/train-016*" "data/train-027*" "data/train-038*" "data/train-049*" "data/test-004*" "data/test-011*" "data/test-018*" --local-dir phreshphish_tmp
```

Then move the `.parquet` files into `SafeShield_Email_HTML_Datasets/datasets/Website_HTML/PhreshPhish_download/`.

**Then build, train and evaluate.** Pages are read as text only: nothing is opened, rendered or run:

```powershell
.venv312\Scripts\python -m src.html_detection.data.build
.venv312\Scripts\python -m src.html_detection.training.train
.venv312\Scripts\python -m src.html_detection.training.evaluate
```

### Rules for measuring

- Tune and compare on the **development** split only. The final sets have already been read several times, so don't
  tune against them or rerun them.
- Training isn't bit-for-bit repeatable, and the live feeds change daily, so a fresh download gives a slightly
  different model.

---

## Accuracy

### The whole app on real Indian messages

Measured on 29 November 2026, commit `762d1ff`. Details: [docs/EVALUATION_CURRENT.md](docs/EVALUATION_CURRENT.md).

**What was measured:** 1,733 real Indian messages from the development split: **54 scams**, plus 1,679 genuine service
messages, bank alerts, adverts and chat. Each message went through the whole app. Its message-model score came from a
model that never saw that message (3-fold held-out scores). The AI reading and live link checks were off.

| Measured | Caught = High or above | Caught = Moderate or above |
|---|---:|---:|
| Scams caught (recall) | 81.5% (95% interval 69% to 90%) | 90.7% (80% to 96%) |
| Genuine messages flagged (false positive rate) | 5.3% | 23.4% |
| Precision | 33.1% | 11.1% |
| F1 | 0.47 | 0.20 |
| Accuracy | 94.3% | 77.1% |
| TP / FP / FN / TN | 44 / 89 / 10 / 1,590 | 49 / 392 / 5 / 1,287 |

**How to read these figures:**

- **Precision is low because scams are rare here:** about 3% of messages. Most false positives are adverts, and
  messages with short links that weren't followed in this offline run.
- **Only 54 scams,** so recall has wide intervals.
- **No labelled real examples** exist for job and investment scams.

### The app on the labelled demo cases

Measured on 62 invented SMS, email and URL cases (`data/samples/evaluation_cases.json`), through **Admin → Evaluation**.

| Measure | Result |
|---|---:|
| Precision | 88.9% |
| Recall | 97.0% |
| F1 | 0.93 |
| Accuracy | 91.9% |
| False positive rate | 13.8% |
| False negative rate | 3.0% |

**The cases are invented,** so this checks the app behaves as designed. It isn't accuracy on real traffic.

**By channel:**

| Channel | Precision | Recall | False positive rate |
|---|---:|---:|---:|
| SMS | 95% | 95% | 6% |
| URLs | 100% | 100% | 0% |
| Email | 70% | 100% | **50%** (3 of 6 genuine emails flagged) |

### Each model on its own held-out test set

| Model | Test set | Result at its High line |
|---|---|---|
| URL classifier `url-charlr-2026.11.28` | 198,469 addresses on domains never seen in training | 72.4% of malicious caught, 1.1% of genuine flagged; current phishing feeds 79.9% caught |
| Email model `email-tfidf-svm-private-2026.11.30` | First email test set (795 phishing, 4,024 genuine) | 90.1% caught, 0.30% false positives |
| | Recent real phishing test (328 phishing, 987 genuine) | 89.0% caught, 2.5% false positives |
| Website HTML model `html-hybrid-2026.11.29` | Pages from templates never seen in training, Sep to Dec 2025 | 65.4% caught, 1.2% false positives (PR-AUC 0.94) |

**Where these come from:** `reports/` and `backend/text/evaluation/results/`.

**The final split** is the set of real messages held back for one last check. It wasn't used for any figure here.

**All results are signals, not proof.** Read [docs/EVALUATION.md](docs/EVALUATION.md) and
[docs/DATASETS.md](docs/DATASETS.md) before quoting any figure.

---

## Tests

| What | Command |
|---|---|
| API | `.venv312\Scripts\python -m pytest backend/api/tests -q` |
| Message and link checks | `.venv312\Scripts\python -m pytest backend/text -q` |
| URL classifier | `.venv312\Scripts\python -m pytest tests/url_detection -q` |
| Lint and types | `.venv312\Scripts\python -m ruff check backend`, then `.venv312\Scripts\python -m pyright` |
| Dashboard and extension | `npm --prefix frontend run check` |

---

## Project layout

| Folder | Holds |
|---|---|
| `backend/api` | The web API: scoring, the email sender check, history, accounts, feedback review, evaluation |
| `backend/text` | Message and link checks, models, training and evaluation scripts |
| `src/url_detection` | The URL classifier: dataset audit and build, features, training, evaluation ([reports/url_pipeline](reports/url_pipeline)) |
| `src/email_detection` | The email model: parsing, data build, training, evaluation ([reports/email_pipeline](reports/email_pipeline)) |
| `src/html_detection` | The website HTML model ([reports/html_pipeline](reports/html_pipeline)) |
| `models` | The small model weights that ship with the code |
| `frontend` | The web dashboard (React and TypeScript) |
| `extension` | The Gmail extension for Chrome |
| `evaluation` | Demo scenarios and stress tests |
| `data` | Invented sample cases (no real messages) |
| `docs` | Brief, mapping, datasets, models, evaluation, history |
| `tools` | `start_demo.py` and `setup.py` |
| `deploy`, `render.yaml`, `frontend/vercel.json` | Online deployment: the API's Docker image for Render and the dashboard for Vercel ([docs/DEPLOY.md](docs/DEPLOY.md)) |

The Android app's source code isn't in this repository; the built app is on the GitHub Release
[`android-app-v1.0`](https://github.com/bhuvanbapat/SafeShield/releases/tag/android-app-v1.0).

---

## Licences and attribution

**Training data:**
- **URL classifier:** CC0, MIT, Apache-2.0, CC BY 4.0, PhishTank.
- **Website HTML model:** PhreshPhish, CC BY 4.0.
- **Email model:** Nazario (CC BY 4.0), the SpamAssassin public corpus, and Enron with names removed. The default
  version is also trained on [Phishing Pot](https://github.com/rf-peixoto/phishing_pot) by
  [rf-peixoto](https://www.linkedin.com/in/rf-peixoto). Phishing Pot is CC BY-NC 4.0, so **that model and its weights
  are for non-commercial use only**. It also uses CEAS 2008 legitimate mail (via Dror Rabin's Hugging Face set and
  PhishMMF, MIT) and SpamAssassin ham (via PhishMMF).
- **Scam-message model:** scam-shield SMS and Gemini-written Indian messages, both CC BY 4.0, plus real Indian
  messages: IMC 2025 reports (CC BY 4.0), junioralive (MIT), IIIT-Delhi 2011 and one person's SMS (no licence stated),
  and PennyWise bank alerts (AGPL-3.0). None of their text is in this repository. Details:
  [Datasets](#1-messages-sms-and-whatsapp-the-scam-message-model).

**This project's code** is under the [MIT License](LICENSE). The training data and the model weights keep their own
licences, listed above: in particular, the default email model's weights are non-commercial only. QR codes are read with
[jsQR](https://github.com/cozmo/jsQR) (Apache-2.0).

**Model and file hashes:** [docs/ORIGIN.md](docs/ORIGIN.md).

**Origin:** this prototype was extracted from the text and URL parts of an earlier project, TrustFeed: see
[docs/ORIGIN.md](docs/ORIGIN.md).
