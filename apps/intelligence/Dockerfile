FROM python:3.14-slim AS builder
WORKDIR /build
COPY requirements.lock ./
RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r requirements.lock \
 && /opt/venv/bin/pip uninstall -y pip setuptools wheel || true

FROM python:3.14-slim
RUN useradd --system --uid 10001 appuser
WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
RUN rm -rf /usr/local/bin/pip* /usr/local/lib/python*/site-packages/pip* /usr/local/lib/python*/ensurepip /opt/venv/lib/python*/site-packages/pip*
COPY src ./src
ENV PATH="/opt/venv/bin:$PATH" PYTHONPATH=/app/src
USER 10001
EXPOSE 8000
CMD ["uvicorn", "agentlens_intelligence.app:app", "--host", "0.0.0.0", "--port", "8000"]
