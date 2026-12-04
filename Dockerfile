# ---- 1. build the React web app ------------------------------------------
FROM node:22-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ---- 2. Python runtime: FastAPI serves the API and the built web app --------
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

RUN useradd -m -u 1000 user
WORKDIR /app

COPY requirements-deploy.txt .
RUN pip install torch --index-url https://download.pytorch.org/whl/cpu \
 && pip install -r requirements-deploy.txt

COPY --chown=user phishguard ./phishguard
COPY --chown=user api ./api
COPY --chown=user --from=web /web/dist ./web/dist
RUN mkdir -p /app/models && chown user /app/models

USER user
# Models are downloaded at startup from the Hugging Face model repo in PHISHGUARD_HF_REPO
# (set it as a Space variable), or mount your own folder at /app/models.
ENV PHISHGUARD_MODEL_DIR=/app/models PORT=7860
EXPOSE 7860
CMD ["sh", "-c", "uvicorn api.main:app --host 0.0.0.0 --port ${PORT} --proxy-headers --forwarded-allow-ips='*'"]
