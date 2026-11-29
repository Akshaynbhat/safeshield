# The SafeShield API for Render (or any Docker host). The dashboard is deployed separately (frontend/, on Vercel).
#
#   FULL_MODELS=false (default): rules, the email, URL and website-page models, sender checks and Nemotron.
#     About 150 MB of memory: fits Render's free plan. Message-model checks report themselves as unavailable,
#     so a genuine message can read Suspicious rather than Safe.
#   FULL_MODELS=true: also PyTorch (CPU) and every model, installed and checked at build time. Needs 2 GB or more.
FROM python:3.12-slim

ARG FULL_MODELS=false
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 HF_HOME=/app/.hf

WORKDIR /app
COPY backend/api/requirements.txt backend/api/requirements.txt
COPY backend/text/requirements-model.txt backend/text/requirements-model.txt
COPY requirements-lock-py312.txt .
RUN pip install -r backend/api/requirements.txt huggingface-hub -c requirements-lock-py312.txt \
 && if [ "$FULL_MODELS" = "true" ]; then \
      pip install torch --index-url https://download.pytorch.org/whl/cpu \
      && pip install -r backend/text/requirements-model.txt -c requirements-lock-py312.txt; \
    fi

COPY backend backend
COPY src src
COPY models models
COPY data data
COPY evaluation evaluation
COPY deploy/start.sh deploy/db_sync.py deploy/
RUN if [ "$FULL_MODELS" = "true" ]; then python -m src.download_models; fi \
 && useradd --create-home safeshield && mkdir -p /var/data && chown -R safeshield /app /var/data
USER safeshield

ENV TEXT_SCAM_CLASSIFIER=${FULL_MODELS}
CMD ["sh", "deploy/start.sh"]
