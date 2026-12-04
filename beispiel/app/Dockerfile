# ABSICHTLICH UNSICHER, nur zum Ausprobieren des Pruefwerkzeugs. Nie bauen, nie betreiben.
# INTENTIONALLY INSECURE. For testing the checker only. Never build, never run.
# Schwaeche 5 / weakness 5: der Container laeuft als root / the container runs as root (last USER is root).
FROM python:3.12.8-slim-bookworm
WORKDIR /app
COPY requirements.txt ./
COPY server/ ./server/
USER root
CMD ["python", "server/assistent.py"]
