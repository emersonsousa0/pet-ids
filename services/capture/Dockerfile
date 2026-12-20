FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    suricata \
    tcpdump \
    iputils-ping \
    net-tools \
    python3 \
    python3-pip \
    ca-certificates \
    && pip install --no-cache-dir redis \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY services/capture/capture_stream.py /app/capture_stream.py

ENV CAPTURE_MODE=pcap \
    PCAP_PATH=/data/pcap/sintetico_pareto.pcap \
    IFACE=eth0 \
    SURICATA_LOG_DIR=/var/log/suricata \
    REDIS_URL=redis://redis:6379/0 \
    REDIS_STREAM=ids:flows \
    REDIS_MAXLEN=10000 \
    POLL_INTERVAL=0.5

CMD ["python3", "/app/capture_stream.py"]