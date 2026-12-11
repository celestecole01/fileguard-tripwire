FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN useradd --create-home --uid 10001 fileguard
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY alembic.ini .
COPY migrations ./migrations
COPY app ./app
RUN mkdir -p /srv/data && chown -R fileguard:fileguard /srv
USER fileguard
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=5 \
  CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/health', timeout=2)"
# One process: migrate first, then serve. A database with tables but no recorded revision stops the container with
# a clear message instead of being modified; see docs/database.md.
CMD ["sh", "-c", "python -m app.dbtools migrate && exec uvicorn app.main:app --host 0.0.0.0 --port 8000"]
