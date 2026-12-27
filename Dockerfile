FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    ZENTRAX_DATABASE_PATH=/var/lib/zentrax/zentrax_discovery.db
WORKDIR /app
COPY requirements.txt requirements-aws.txt requirements-cloud.txt ./
RUN pip install --no-cache-dir -r requirements-cloud.txt \
    && groupadd --system --gid 10001 zentrax \
    && useradd --system --uid 10001 --gid zentrax --home-dir /app --shell /usr/sbin/nologin zentrax \
    && install -d --owner=zentrax --group=zentrax /var/lib/zentrax
COPY --chown=zentrax:zentrax . .
USER 10001:10001
EXPOSE 8000
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000"]
