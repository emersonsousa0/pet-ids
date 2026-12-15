FROM python:3.12-slim
WORKDIR /app
COPY services/alerts/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY services/alerts/alerts_service ./alerts_service
CMD ["python", "-m", "alerts_service.main"]
