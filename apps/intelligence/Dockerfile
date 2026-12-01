FROM python:3.14-slim
RUN useradd --system --uid 10001 appuser
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .
USER 10001
EXPOSE 8000
CMD ["uvicorn", "agentlens_intelligence.app:app", "--host", "0.0.0.0", "--port", "8000"]
