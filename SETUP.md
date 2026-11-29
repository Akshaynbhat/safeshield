# Set up

Run from this folder, with any Python 3 and Node 18 or later:

```powershell
python tools/start_demo.py
```

On a fresh clone it asks once (yes or no), then sets everything up (`tools/setup.py`) and starts the app. In order:

1. installs `uv` if it's missing;
2. creates `.venv312` with Python 3.12 (`uv` downloads 3.12 when needed);
3. installs the pinned packages, with PyTorch's CUDA 12.4 build when an NVIDIA GPU is found;
4. installs every model (`src/download_models.py`);
5. runs `npm ci` for the dashboard.

Each step is skipped when it's already done. Every later start only checks the models (a second or two). If any is missing
or damaged, it lists it and asks yes or no before installing. With nobody to answer (no terminal), the answer is no and
the app starts without it. `.venv312` is the one environment for running, linting, type-checking and testing.

The same steps by hand, if you'd rather run them yourself:

| Step | Command |
|---|---|
| 1. Environment | `pip install uv`, then `uv python install 3.12`, then `uv venv --python 3.12 .venv312` |
| 2. Core | `uv pip install --python .venv312/Scripts/python.exe -r backend/api/requirements-dev.txt -c requirements-lock-py312.txt` |
| 3. PyTorch with an NVIDIA GPU | `uv pip install --python .venv312/Scripts/python.exe torch==2.6.0 --index-url https://download.pytorch.org/whl/cu124`. Without a GPU, leave out `--index-url` and what follows |
| 4. Models | `uv pip install --python .venv312/Scripts/python.exe -r backend/text/requirements-model.txt -c requirements-lock-py312.txt` |
| 5. Every model (about 1.6 GB the first time) | `.venv312/Scripts/python -m src.download_models` |
| 6. Dashboard | `npm --prefix frontend ci` |
| 7. Start | `.venv312/Scripts/python tools/start_demo.py` |

Step 7 prints what is and isn't ready.

## The trained message model

It is looked for in `local_data/models/scam-classifier-in`. `src/download_models.py` installs it from the GitHub Release
`scam-classifier-in-2026.11.25` (file `scam-classifier-in.zip`, made by `pack-scam-classifier`), checking every file. To
install it from a zip by hand, or move it to another machine:

| Step | Command |
|---|---|
| Pack (485 MB) | `.venv312/Scripts/python -m backend.text pack-scam-classifier scam.zip` |
| Install | `.venv312/Scripts/python -m backend.text install-scam-classifier scam.zip` |
| Check | `.venv312/Scripts/python -m backend.text check-scam-classifier` |

Every file is checked by size and SHA-256. Until that release is published, the automatic install says so and the
public fallback model reads messages. Publishing it needs a decision about the licences
of its training text (docs/DATASETS.md). `SCAM_DATA_DIR` moves `local_data` elsewhere.

## Retrain the message model

Needs a GPU with 6 GB, `requirements-eval.txt` and the MuRIL weights (about 950 MB, fetched on first use). Since 28 November
2026, `--full` refuses to replace the live weights unless `--replace-live` is added; train a candidate with
`--candidate NAME` instead and put it through `backend.text.model_registry` (docs/REVIEW_AND_FEEDBACK.md). **Back up
`local_data/models` before `--replace-live`.**

| Step | Command | Time on an RTX 4050 Laptop |
|---|---|---|
| Messages | `python -m backend.text.collect_indian_messages` | 2 minutes |
| Scores for unseen messages | `python -m backend.text.train_scam_classifier --folds 3` | 30 minutes |
| Weights | `python -m backend.text.train_scam_classifier --full --replace-live`, or `--candidate NAME` | 10 minutes |
| Score | `python -m backend.text.fit_scam_fusion` | 4 minutes |
| Development check | `python -m backend.text.evaluation.run_app_eval --split dev --label check` | A few minutes |

The final sets have been read several times. Don't tune against them; use the development split.
Training isn't bit-for-bit repeatable, so it changes the weights' hash and the score must be refitted.

## Retrain the link model (no GPU)

`python -m backend.text.collect_url_data`, then `python -m backend.text.train_url_model`, then
`python -m backend.text.evaluation.run_url_real_eval --label check`. The feeds change daily, so a fresh download gives a
different model. The snapshot used so far is in `local_data/datasets/urls_real`.

## Reviewers and the database

The first start after 28 November 2026 adds the review tables and the account role to `cases.db`, after copying it to
`cases.backup-pre-0001-<time>.db`. `python -m backend.api.app.migrations status` shows the steps; `down 0001` undoes them.
Give an account the reviewer role with `python -m backend.api.app.auth grant-admin <email>`.
