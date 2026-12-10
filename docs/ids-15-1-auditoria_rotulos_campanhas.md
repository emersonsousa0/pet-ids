> **Status: dados de desenvolvimento.** Os rótulos do dataset são consistentes com atribuição por janela de tempo (ver `ids-15-1-auditoria_rotulos_campanhas.md`). Estes números servem para desenvolver o pipeline e **não devem ser reportados como resultado do modelo**.

# Auditoria de Rótulos e Campanhas — `pet-ids`

## Resumo Executivo
Os dados são **fortemente consistentes com rotulagem por janela de tempo** (confiança **alta**): dos 592 blocos de 1 minuto no dataset original, **470 são 100% ataque**, **122 são 100% benigno** e **0 são mistos**. Um classificador treinado **exclusivamente com o horário (`Stime`)** obteve **F1 = 1,000** e **PR-AUC = 1,000** em validação agrupada por tempo. Como consequência, 100% do tráfego de fundo (LLMNR, mDNS, NetBIOS, DHCP, ICMPv6, SSDP) dentro das janelas de ataque foi rotulado como `Label=1`. Geramos `data/Dataset_fluxo_ml_v2.csv` com `label_strict`, `ambiguous`, `campaign_id` e `keep_v2` (4.894 benignos e 1.520 ataques únicos em 821 campanhas, 0% quase-duplicatas). No `v2`, o `IsolationForest` obteve **70,26% de recall a FPR=5%** (contra 15,02% no `v1`) e o modelo completo (`C`, PR-AUC 0,9845) ficou à frente do baseline trivial (`A`, PR-AUC 0,9181). **Os resultados de `v1` e `v2` não são comparáveis**: o conjunto de avaliação mudou (a campanha TCP/53 saiu quase toda e a prevalência de ataque caiu de ~82% para ~24%).

---

## Parte 1: Como o `Label` foi atribuído

### 1.1 e 1.2 Linha do tempo e Teste decisivo por horário
- **Fato medido**: Em blocos de 1 minuto (`Stime` no original), há **470 blocos 100% ataque**, **122 blocos 100% benigno** e **0 blocos mistos** (total: 592 blocos).
- **Fato medido**: Um `RandomForestClassifier` usando **somente** `secs_from_start` e `hour` em `GroupKFold(5)` por blocos de 5 minutos obteve:
  - `F1 (ataque) = 1,0000` | `Recall = 1,0000` | `FPR = 0,0000` | `PR-AUC (ataque) = 1,0000` | Matriz: `[[5756, 0], [0, 27113]]`.

![Linha do Tempo: Proporção de Ataques por Minuto](img/timeline_label_ratio.png)

### 1.3 Tráfego de fundo dentro vs. fora das janelas de ataque
| Serviço | Total | Dentro da janela (`Label=1` %) | Fora da janela (`Label=1` %) |
|---|---:|---:|---:|
| LLMNR (5355) | 908 | 824 (**100,0%**) | 84 (**0,0%**) |
| mDNS (5353) | 302 | 264 (**100,0%**) | 38 (**0,0%**) |
| NetBIOS (137/138) | 273 | 237 (**100,0%**) | 36 (**0,0%**) |
| DHCP (67/68) | 154 | 129 (**100,0%**) | 25 (**0,0%**) |
| ICMPv6 | 472 | 437 (**100,0%**) | 35 (**0,0%**) |
| SSDP (1900) | 49 | 49 (**100,0%**) | 0 (**0,0%**) |

### 1.4 e 1.5 Conflitos de quase-duplicatas e HTTP
- **Conflitos (1.4)**: **36 grupos** de quase-duplicatas (1.218 linhas) possuem `Label=0` e `Label=1` simultaneamente (ex.: UDP/5355 `new` `failed`: 195 ataque vs 16 benigno).
- **HTTP (1.5)**: **12 combinações** `(método, URI)` aparecem em ambas as classes no original (ex.: `GET /`: 3.727 benignos vs 75 ataques; `GET /robots.txt`: 1.260 vs 5; `GET /dvwa/login.php`: 54 vs 272).

### 1.6 e 1.7 Origem dos ataques e divergência de contagem
- **Origem (1.6)**: `192.168.56.1` gera **24.524 ataques** e **16.632 benignos**; `192.168.56.102` gera 401 ataques e 9.427 benignos; `192.168.56.103` gera apenas ataques (2.859).
- **Divergência (1.7)**: A contagem real no `Dataset_resumido.csv` é **26.280 benignos (`Label=0`)** e **29.546 ataques (`Label=1`)**. Pendente: a causa da divergência com os valores 26.291/29.535 da tabela anterior não foi identificada; a contagem de referência é a do arquivo.

---

## Parte 2: Campanhas de Ataque (`--gap-min 5`)

- **Total de campanhas**: **3.739** (4 ataques sem `Stime` ficaram fora).
- **Campanhas suspeitas de tráfego de fundo**: **766** (portas 5355, 5353, 137, 138, 67, 68, 1900 ou ICMPv6/IGMP).

| `campaign_id` | Início | Fim | Fluxos | `proto` | `dsport` | `state` | `dur` med. (s) | Quase-dup % | Fundo? |
|---|---|---|---:|---|---:|---|---:|---:|:---:|
| `C133` | 2025-07-30 23:13:29 | 23:24:35 | 16.273 | TCP | 53 | `new` | 15,00 | 99,88% | Não |
| `C3411` | 2025-07-30 11:45:28 | 11:45:28 | 141 | IPv6-ICMP | -1 | `new` | 0,00 | 99,29% | **Sim** |
| `C141` | 2025-07-30 12:19:40 | 12:20:11 | 123 | TCP | 80 | `closed` | 15,03 | 54,47% | Não |
| `C142` | 2025-07-30 12:25:50 | 12:26:21 | 120 | TCP | 80 | `closed` | 15,04 | 50,00% | Não |
| `C105` | 2025-07-30 23:45:07 | 23:49:11 | 104 | TCP | 21 | `closed` | 9,64 | 10,58% | Não |
| `C3166` | 2025-07-30 23:58:57 | 00:03:30 | 80 | TCP | 8180 | `closed` | 3,08 | 20,00% | Não |

---

## Parte 3: Dataset `v2` (`data/Dataset_fluxo_ml_v2.csv`)

Regra `label_strict = 1`: `label_orig == 1` **e** `srcip` ∈ IPs atacantes inferidos (`>= 100` fluxos de ataque) **e** `dsport` ∉ portas de fundo **e** `proto` ∉ `{ICMPv6, IPv6-ICMP, IGMP}`.
- Linhas onde `label_orig != label_strict`: **1.995**.
- Total marcado como `ambiguous = 1`: **2.174**.
- Os 1.820 ataques incompletos (`dur` NaN) não foram preenchidos com zero; não há outra coluna no original que recupere a duração exata.

| Versão | Benignos | Ataques | Campanhas | % Quase-duplicatas |
|---|---:|---:|---:|---:|
| Rótulo original (`label_orig`) | 5.746 | 26.926 | 3.740 | 78,86% |
| Rótulo estrito (`label_strict`) | 7.741 | 24.931 | 2.916 | 78,86% |
| **`v2` final (`keep_v2 == 1`)** | **4.894** | **1.520** | **821** | **0,00%** |

---

> **Limitações do `label_strict`:** a lista de "IPs atacantes" foi inferida por volume de fluxos com `Label=1`, ou seja, a partir do próprio rótulo por janela. Inclui `192.168.56.102` (a vítima) e endereços IPv6 que parecem pertencer ao próprio host `192.168.56.1`. O rótulo mudou em apenas 1.995 linhas (~7% dos ataques). Além disso, 1.167 dos 1.520 ataques do `v2` ficaram no grupo `C_SMALL`, o que enfraquece a validação leave-one-campaign-out.

## Parte 4: Efeito nas Métricas (`v2`)

### 4.1 Leave-One-Campaign-Out (Modelo C — RandomForest)
| Campanha | `n_attack` | Recall | FPR (Benigno) |
|---|---:|---:|---:|
| `C105` | 93 | 1,0000 | 0,0286 |
| `C141` | 56 | 0,8036 | 0,0000 |
| `C142` | 35 | 0,9714 | 0,0041 |
| `C2500` | 47 | 1,0000 | 0,0020 |
| `C2515` | 34 | 0,7647 | 0,0031 |
| `C3145` | 24 | 1,0000 | 0,0276 |
| `C3166` | 64 | 1,0000 | 0,0000 |
| `C_SMALL` (<20 fluxos) | 1.167 | 0,9477 | 0,0041 |

### 4.2 e 4.3 Comparação `v1` (Auditoria anterior) vs. `v2` (Campanhas limitadas)
| Modelo | Algoritmo | F1 (`v1` → `v2`) | FPR (`v1` → `v2`) | PR-AUC Ataque (`v1` → `v2`) | PR-AUC Benigno (`v1` → `v2`) |
|---|---|---:|---:|---:|---:|
| **A** (`proto, dsport, state`) | RF | 0,9764 → **0,9243** | 0,0313 → **0,0031** | 0,9975 → **0,9181** | 0,9200 → **0,9514** |
| **C** (Todas do contrato) | RF | 0,9867 → **0,9574** | 0,0278 → **0,0072** | 0,9963 → **0,9845** | 0,9688 → **0,9952** |
| **D** (`C` sem `dsport`) | RF | 0,9869 → **0,9640** | 0,0282 → **0,0072** | 0,9963 → **0,9855** | 0,9688 → **0,9958** |

**Conclusão explícita**: No `v2`, o modelo A (`PR-AUC = 0,9181`) **não** chega mais perto do modelo C (`PR-AUC = 0,9845`), indicando que o atalho por porta/protocolo diminuiu no v2, mas parte dessa diferença vem da mudança do conjunto de avaliação.

### 4.4 Reavaliação do `IsolationForest` (treinado só com benignos iniciais)
- **ROC-AUC**: `0,9648` | **PR-AUC**: `0,9286` | **Scores únicos**: 1.881 em 2.989 linhas.
- **Recall @ FPR 1%**: `11,64%` | **Recall @ FPR 5%**: **`70,26%`** (vs. 15,02% no `v1`) | **Recall @ FPR 10%**: `98,55%`.

---

## Conclusões e perguntas para o organizador
A hipótese mais consistente com os dados é **rotulagem exclusivamente por janela de tempo** (confiança **alta**: 0 blocos mistos de 1 min e `F1 = 1,0` usando apenas `Stime`).

**Perguntas objetivas para o organizador:**
1. O `Label` foi de fato atribuído apenas por janelas de horário de início/fim de cada cenário no laboratório?
2. Quais IPs (`192.168.56.1`, `192.168.56.103`, etc.) pertenciam às máquinas atacantes e quais às vítimas em cada janela?
3. A campanha `C133` (16.273 fluxos TCP/53 `new`) corresponde a um flood/scan de DNS intencional ou a falha de resolução durante o experimento?
4. É possível fornecer os logs do Suricata (`eve.json`) ou timestamps exatos das ferramentas de ataque para rotular por sessão/fluxo em vez de janela?
