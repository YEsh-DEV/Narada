FROM python:3.14-slim
RUN useradd --system --uid 10001 appuser
WORKDIR /app
RUN pip install --no-cache-dir fastapi==0.128.0 uvicorn==0.40.0
COPY app.py ./app.py
USER 10001
EXPOSE 8090
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8090"]
