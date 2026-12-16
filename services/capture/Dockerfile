ARG SURICATA_IMAGEM=jasonish/suricata:8.0.3@sha256:3f7b2f06e4667e4149deb34c52f278213a4a9b74bf926939aa5cbfc6c595dca0
FROM ${SURICATA_IMAGEM}

WORKDIR /app

RUN dnf install -y python3 python3-pip && dnf clean all || \
    (apt-get update && apt-get install -y --no-install-recommends python3 python3-pip && rm -rf /var/lib/apt/lists/*)

COPY services/capture/requirements.txt /app/services/capture/requirements.txt
RUN pip3 install --no-cache-dir -r /app/services/capture/requirements.txt

COPY services/capture /app/services/capture
RUN chmod +x /app/services/capture/entrypoint.sh

ENTRYPOINT ["/app/services/capture/entrypoint.sh"]
