# IDS 14: Suricata em contêiner lendo PCAP com regras ET Open.
#
# Versao fixada: 8.0.3, a mesma registrada na implementacao do Suricata da IDS 5
# (docs/Relatorio_Tecnico_IDS5-1.md). O digest garante que o binario e o
# suricata.yaml padrao sejam sempre os mesmos.
ARG SURICATA_IMAGEM=jasonish/suricata:8.0.3@sha256:3f7b2f06e4667e4149deb34c52f278213a4a9b74bf926939aa5cbfc6c595dca0
FROM ${SURICATA_IMAGEM}

ARG SURICATA_IMAGEM
ENV IDS_SURICATA_IMAGEM=${SURICATA_IMAGEM}

COPY services/suricata/ids-suricata /usr/local/bin/ids-suricata
COPY services/suricata/cobertura_pareto.py services/suricata/manifesto.py /opt/ids/
COPY lab/gera_pcap_sintetico.py /opt/ids/
COPY services/suricata/publisher.py /opt/ids/
RUN chmod 0755 /usr/local/bin/ids-suricata \
    && mkdir -p /pcaps /saida

RUN dnf install -y python3-pip \
    && python3 -m pip install --no-cache-dir redis==5.2.1 \
    && dnf clean all

ENTRYPOINT ["/usr/local/bin/ids-suricata"]
CMD ["versao"]
