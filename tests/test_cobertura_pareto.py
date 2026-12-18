"""Testes unitarios de services/suricata/cobertura_pareto.py (IDS 14)."""

import json
import tempfile
import unittest
from pathlib import Path

from _carregar import carregar_modulo

cp = carregar_modulo("services/suricata/cobertura_pareto.py", "cobertura_pareto")


def fluxo(flow_id, proto, porta):
    return {
        "event_type": "flow",
        "flow_id": flow_id,
        "proto": proto,
        "dest_port": porta,
    }


def alerta(flow_id, sid, assinatura, **extra):
    evento = {
        "event_type": "alert",
        "flow_id": flow_id,
        "alert": {
            "signature_id": sid,
            "signature": assinatura,
            "category": "Teste",
        },
    }
    evento.update(extra)
    return evento


class BaseComPasta(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.pasta = Path(self._tmp.name)


class TestClassificacao(unittest.TestCase):
    def test_normalizar_protocolo(self):
        casos = {
            "6": "TCP (6)",
            "6.0": "TCP (6)",
            " tcp ": "TCP (6)",
            "1": "ICMP (1)",
            "icmp": "ICMP (1)",
            "17": "UDP (17)",
            "udp": "UDP (17)",
            "0": "HOPOPT/Zero (0)",
            "0.0": "HOPOPT/Zero (0)",
            "IPv6-ICMP": "IPV6-ICMP",
        }
        for entrada, esperado in casos.items():
            with self.subTest(entrada=entrada):
                self.assertEqual(cp.normalizar_protocolo(entrada), esperado)

    def test_classificar_por_protocolo_e_porta(self):
        casos = [
            ("ICMP", None, cp.ICMP),
            ("TCP", 53, cp.TCP53),
            ("TCP", "53", cp.TCP53),
            ("TCP", 80, cp.WEB),
            ("TCP", 8180, cp.WEB),
            ("TCP", 8009, cp.WEB),
            ("TCP", 21, cp.FTP),
            ("TCP", 22, cp.SCAN),
            ("TCP", "texto", cp.SCAN),
            ("TCP", None, cp.SCAN),
            ("UDP", 53, cp.UDP),
            (0, 80, cp.PROTO0),
            ("IPv6-ICMP", None, cp.OUTROS),
        ]
        for proto, porta, esperado in casos:
            with self.subTest(proto=proto, porta=porta):
                self.assertEqual(cp.classificar(proto, porta), esperado)

    def test_origem_da_regra(self):
        casos = {
            "ET SCAN Nmap": "et_open",
            "GPL ICMP_INFO PING": "et_open",
            "SURICATA STREAM invalid ack": "motor",
            "Regra do laboratorio": "outra",
        }
        for assinatura, esperado in casos.items():
            with self.subTest(assinatura=assinatura):
                self.assertEqual(cp.origem_da_regra(assinatura), esperado)

    def test_ranking_padrao_cobre_todas_as_categorias_prioritarias(self):
        prioritarias = [c for c, prioritaria in cp.RANKING_PARETO if prioritaria]
        self.assertEqual(prioritarias, [cp.ICMP, cp.TCP53, cp.SCAN])


class TestLeitura(BaseComPasta):
    def test_ler_ranking_sem_arquivo_devolve_copia_do_padrao(self):
        ranking = cp.ler_ranking(None)
        self.assertEqual(ranking, cp.RANKING_PARETO)
        self.assertIsNot(ranking, cp.RANKING_PARETO)

    def test_ler_ranking_do_csv_da_ids_6(self):
        csv_pareto = self.pasta / "pareto.csv"
        csv_pareto.write_text(
            "Categoria Inferida,Prioritário (Top 80% CIA)\n"
            "Categoria A,SIM\n"
            "Categoria B,NÃO\n",
            encoding="utf-8",
        )
        self.assertEqual(
            cp.ler_ranking(csv_pareto), [("Categoria A", True), ("Categoria B", False)]
        )

    def test_ler_eve_separa_fluxos_alertas_e_conta_tipos(self):
        linhas = [
            json.dumps(fluxo(1, "TCP", 80)),
            "",
            json.dumps(alerta(1, 1, "ET X")),
            json.dumps({"event_type": "stats"}),
        ]
        eve = self.pasta / "eve.json"
        eve.write_text("\n".join(linhas) + "\n", encoding="utf-8")
        fluxos, alertas, tipos = cp.ler_eve(eve)
        self.assertEqual(list(fluxos), [1])
        self.assertEqual(len(alertas), 1)
        self.assertEqual(dict(tipos), {"flow": 1, "alert": 1, "stats": 1})

    def test_ler_regras_distingue_habilitadas_e_comentadas(self):
        regras_txt = self.pasta / "suricata.rules"
        regras_txt.write_text(
            "# comentario solto\n"
            'alert icmp any any -> any any (msg:"GPL ICMP_INFO PING *NIX"; '
            "sid:2100366; rev:1;)\n"
            '# alert tcp any any -> any 53 (msg:"ET DNS flood"; sid:2019404; rev:2;)\n'
            "linha que nao e regra\n",
            encoding="utf-8",
        )
        regras, habilitadas = cp.ler_regras(regras_txt)
        self.assertEqual(habilitadas, 1)
        self.assertEqual(
            regras[2100366], {"habilitada": True, "msg": "GPL ICMP_INFO PING *NIX"}
        )
        self.assertEqual(regras[2019404], {"habilitada": False, "msg": "ET DNS flood"})

    def test_ler_regras_sem_arquivo(self):
        self.assertEqual(cp.ler_regras(None), ({}, 0))
        self.assertEqual(cp.ler_regras(self.pasta / "nao_existe.rules"), ({}, 0))


class TestCategoriaDoAlerta(unittest.TestCase):
    def test_usa_o_fluxo_quando_ele_existe(self):
        fluxos = {1: fluxo(1, "TCP", 53)}
        evento = alerta(1, 1, "ET X", proto="ICMP", dest_port=9999)
        self.assertEqual(cp.categoria_do_alerta(evento, fluxos), cp.TCP53)

    def test_sem_fluxo_usa_a_porta_do_proprio_alerta(self):
        evento = alerta(7, 1, "ET X", proto="TCP", dest_port=21)
        self.assertEqual(cp.categoria_do_alerta(evento, {}), cp.FTP)

    def test_alerta_to_client_usa_a_porta_de_origem(self):
        evento = alerta(
            7,
            1,
            "ET X",
            proto="TCP",
            dest_port=41000,
            src_port=80,
            direction="to_client",
        )
        self.assertEqual(cp.categoria_do_alerta(evento, {}), cp.WEB)


class TestEstadoReferencias(unittest.TestCase):
    def test_habilitada_desabilitada_e_ausente(self):
        regras = {
            2100366: {"habilitada": True, "msg": "GPL ICMP_INFO PING *NIX"},
            2100384: {"habilitada": False, "msg": "GPL ICMP"},
        }
        estado = cp.estado_referencias(cp.ICMP, regras)
        self.assertEqual(
            [(e["signature_id"], e["estado"]) for e in estado],
            [(2100366, "habilitada"), (2100384, "desabilitada"), (2100469, "ausente")],
        )

    def test_categoria_sem_regras_de_referencia(self):
        self.assertEqual(cp.estado_referencias(cp.PROTO0, {}), [])


class TestCalcular(unittest.TestCase):
    def setUp(self):
        self.fluxos = {
            1: fluxo(1, "ICMP", None),
            2: fluxo(2, "TCP", 53),
            3: fluxo(3, "TCP", 22),
            4: fluxo(4, "UDP", 123),
        }
        self.alertas = [
            alerta(1, 2100366, "GPL ICMP_INFO PING *NIX"),
            alerta(1, 2100366, "GPL ICMP_INFO PING *NIX"),
            alerta(1, 2100384, "ET ICMP outro"),
            alerta(2, 9000001, "SURICATA STREAM invalid"),
        ]
        linhas = cp.calcular(self.fluxos, self.alertas, cp.RANKING_PARETO, {})
        self.por_categoria = {linha["categoria"]: linha for linha in linhas}

    def test_status_de_cada_categoria(self):
        esperado = {
            cp.ICMP: "COBERTA",
            cp.TCP53: "SO_MOTOR",
            cp.SCAN: "NAO_COBERTA",
            cp.UDP: "NAO_COBERTA",
            cp.WEB: "SEM_FLUXO",
            cp.FTP: "SEM_FLUXO",
        }
        for categoria, status in esperado.items():
            with self.subTest(categoria=categoria):
                self.assertEqual(self.por_categoria[categoria]["status"], status)

    def test_contadores_da_categoria_coberta(self):
        icmp = self.por_categoria[cp.ICMP]
        self.assertEqual(icmp["ranking"], 1)
        self.assertTrue(icmp["prioritaria_80_20"])
        self.assertEqual(icmp["fluxos_no_eve"], 1)
        self.assertEqual(icmp["fluxos_com_alerta"], 1)
        self.assertEqual(icmp["alertas_et_open"], 3)
        self.assertEqual(icmp["alertas_motor"], 0)
        self.assertEqual(icmp["alertas_total"], 3)

    def test_assinaturas_ordenadas_por_quantidade(self):
        assinaturas = self.por_categoria[cp.ICMP]["assinaturas"]
        self.assertEqual([a["signature_id"] for a in assinaturas], [2100366, 2100384])
        self.assertEqual([a["alertas"] for a in assinaturas], [2, 1])
        self.assertEqual({a["origem"] for a in assinaturas}, {"et_open"})

    def test_uma_linha_por_categoria_do_ranking(self):
        self.assertEqual(len(self.por_categoria), len(cp.RANKING_PARETO))


if __name__ == "__main__":
    unittest.main()
