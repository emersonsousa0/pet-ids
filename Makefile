.PHONY: up down reset logs lint test suricata-build suricata-regras suricata-pcap suricata-demo

PCAP ?= sintetico_pareto.pcap
SURICATA = HOST_UID=$$(id -u) HOST_GID=$$(id -g) docker compose run --rm -T suricata

up:
	git config core.hooksPath .githooks
	docker compose up -d --wait

down:
	docker compose down

reset:
	docker compose down -v

logs:
	docker compose logs -f

lint:
	docker compose run --rm -T tools check .
	docker compose run --rm -T tools format --check .

test:
	python3 -m unittest discover -s tests -v

suricata-build:
	docker compose build suricata

suricata-regras: suricata-build
	$(SURICATA) regras

suricata-pcap: suricata-build
	$(SURICATA) pcap $(PCAP)

suricata-demo: suricata-build
	$(SURICATA) pcap-sintetico
	$(SURICATA) pcap sintetico_pareto.pcap
	REDE_PERFIL=laboratorio $(SURICATA) pcap sintetico_pareto.pcap
