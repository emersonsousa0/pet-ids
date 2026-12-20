.PHONY: up down reset logs lint suricata-build suricata-regras suricata-pcap suricata-demo suricata-test

PCAP ?= sintetico_pareto.pcap
SURICATA = HOST_UID=$$(id -u) HOST_GID=$$(id -g) docker compose run --rm -T suricata
SURICATA_TESTES = services.suricata.test_publisher services.suricata.test_publisher_bordas \
	services.suricata.test_integracao_redis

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

# IDS 18: testes do publicador na imagem do Suricata (Python 3.9 + redis-py) com o Redis do compose.
suricata-test: suricata-build
	docker compose run --rm -T -v "$$(pwd):/repo" -w /repo -e PYTHONDONTWRITEBYTECODE=1 \
		--entrypoint python3 suricata -m unittest -v $(SURICATA_TESTES)
