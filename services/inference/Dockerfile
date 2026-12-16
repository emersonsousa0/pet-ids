FROM python:3.12-slim

WORKDIR /app

COPY services/inference/requirements.txt /app/services/inference/requirements.txt
RUN pip install --no-cache-dir -r /app/services/inference/requirements.txt

COPY services/inference /app/services/inference

CMD ["python", "-m", "services.inference.predictor"]
