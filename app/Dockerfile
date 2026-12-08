# Image de base épinglée par digest (python:3.12.16-slim), comme dans le workflow du formateur.
# Dependabot propose la mise à jour du digest (.github/dependabot.yml).
FROM python:3.12.16-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# --require-hashes : une dépendance modifiée sur PyPI après le verrouillage fait échouer le build.
COPY requirements.txt .
RUN pip install --require-hashes --no-deps -r requirements.txt

COPY coffre/ ./coffre/

# Utilisateur sans privilège, sans shell de connexion ni répertoire personnel.
USER 10001:10001

EXPOSE 8000
CMD ["uvicorn", "coffre.api:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*"]
