#!/usr/bin/env bash
set -euo pipefail

CAPTURE_MODE="${CAPTURE_MODE:-pcap}"
PCAP_FILE="${PCAP_FILE:-/pcaps/sintetico_pareto.pcap}"
CAPTURE_INTERFACE="${CAPTURE_INTERFACE:-eth0}"
EVE_DIR="${EVE_DIR:-/var/log/suricata}"
EVE_FILE="${EVE_DIR}/eve.json"
REDIS_URL="${REDIS_URL:-redis://redis:6379/0}"

mkdir -p "${EVE_DIR}"

if [ "${CAPTURE_MODE}" = "pcap" ]; then
  if [ ! -f "${PCAP_FILE}" ]; then
    echo "PCAP nao encontrado: ${PCAP_FILE}" >&2
    exit 1
  fi
  rm -f "${EVE_FILE}"
  suricata -r "${PCAP_FILE}" -l "${EVE_DIR}"
  exec python3 -m services.capture.publisher --eve-file "${EVE_FILE}" --redis-url "${REDIS_URL}"
elif [ "${CAPTURE_MODE}" = "live" ]; then
  suricata -i "${CAPTURE_INTERFACE}" -l "${EVE_DIR}" -D
  exec python3 -m services.capture.publisher --eve-file "${EVE_FILE}" --redis-url "${REDIS_URL}" --follow
else
  echo "CAPTURE_MODE invalido: ${CAPTURE_MODE} (use 'pcap' ou 'live')" >&2
  exit 1
fi
