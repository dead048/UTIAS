FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN --mount=type=secret,id=proxy_ca if [ -s /run/secrets/proxy_ca ]; then export PIP_CERT=/run/secrets/proxy_ca; fi; pip install --no-cache-dir -r requirements.txt
COPY --chown=10001:10001 backend backend
COPY --chown=10001:10001 scripts scripts
ENV BACKUP_DIR=/var/lib/utias/backups
RUN mkdir -p /var/lib/utias/backups && chown 10001:10001 /var/lib/utias/backups
USER 10001
CMD ["python","-m","uvicorn","backend.main:app","--host","0.0.0.0","--port","9000","--no-access-log"]
