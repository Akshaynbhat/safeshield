"""Where downloaded datasets, trained weights and annotation files live. None of it is committed.

The default is local_data/ in this project, so training here can't overwrite files another project uses.
SCAM_DATA_DIR points somewhere else.
"""

import os
from pathlib import Path

DATA_ROOT = Path(os.getenv("SCAM_DATA_DIR", "") or Path(__file__).resolve().parents[2] / "local_data")
