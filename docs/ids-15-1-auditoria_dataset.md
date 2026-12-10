> **Status: dados de desenvolvimento.** Os rótulos do dataset são consistentes com atribuição por janela de tempo (ver `ids-15-1-auditoria_rotulos_campanhas.md`). Estes números servem para desenvolver o pipeline e **não devem ser reportados como resultado do modelo**.

# Auditoria do Dataset `pet-ids`

## Resumo Executivo
O dataset preparado (`data/Dataset_fluxo_ml.csv`, 32.672 linhas, 16 colunas) **não é confiável para treino final sem correções estruturais**. Embora a preparação tenha removido exatamente os 21.233 eventos HTTP e 1.921 registros incompletos (casando 32.664 de 32.672 linhas com o original), o conjunto resultante apresenta **78,86% de quase-duplicatas** (92,65% nos ataques) e **80,83% de vazamento** em split aleatório 80/20. Além disso, o split temporal 70/30 é **degenerado** (uma classe ausente no teste), e um baseline trivial com apenas `proto`, `dsport` e `state` atinge **F1 = 0,977** e **PR-AUC = 0,998**, praticamente empatado com o modelo completo (**F1 = 0,987**), evidenciando forte separabilidade por artefato de laboratório (96,15% do tráfego benigno é HTTP na porta 80, enquanto ataques concentram-se em TCP/53 e UDP/5355). Em cenário realista com prevalência de 0,1% de ataque, a precisão esperada cai para **4,25%** mesmo com recall de 95%.

---

## Análise 1: O que foi excluído na preparação

A comparação entre `data/Dataset_resumido.csv` (55.826 linhas, 25 colunas) e `data/Dataset_fluxo_ml.csv` (32.672 linhas, 16 colunas) foi feita pelas 16 colunas em comum (normalizando `synack`/`ackdat` booleanos/NaN para `0`/`1` e `service`/`ct_state_ttl` ausentes para `"none"`).

| Categoria | Total | Benigno (`Label=0`) | Ataque (`Label=1`) | Observação |
|---|---:|---:|---:|---|
| Original (`Dataset_resumido.csv`) | 55.826 | 26.291 | 29.535 | 25 colunas |
| Preparado (`Dataset_fluxo_ml.csv`) | 32.672 | 5.746 | 26.926 | 16 colunas (~82,4% ataque) |
| Casados (Original ↔ Preparado) | 32.664 | 5.742 | 26.922 | 8 linhas do preparado não casaram |
| Excluídos: Eventos HTTP | 21.233 | 20.433 | 800 | `trans_depth` ou `res_bdy_len` preenchidos |
| Excluídos: Incompletos (`dur` NaN) | 1.921 | 101 | 1.820 | Sem `state` (`none` = 1.820) |
| Excluídos: Outros | 8 | 4 | 4 | Diferença residual de casamento |

### Foco nos 1.820 ataques incompletos excluídos
- **Protocolo**: TCP (1.283), UDP (535), ICMP (2).
- **Portas de destino (`dsport`) mais afetadas**: `21` (1.084), `68` (443), `53` (56), `445` (40), `8180` (37), `67` (36), `22` (16), `25` (14), `2121` (12), `5900` (9).
- **Serviço**: `none` (1.742), `dhcp` (36), `tls` (10), `failed` (8), `smb` (7), `ftp` (7), `smtp` (7), `rfb` (2), `http` (1).
- **Impacto**: ataques em FTP (porta 21) e DHCP (portas 67/68) perderam quase toda a representatividade ao filtrar `dur` preenchido.

### Top 10 combinações (`trans_depth` / `res_bdy_len`) nos 800 ataques HTTP excluídos
> Nota: O dataset original não possui colunas explícitas de método HTTP nem URL; os valores de método/URI estão armazenados em `trans_depth` e `res_bdy_len`.

| # | Método (`trans_depth`) | URI (`res_bdy_len`) | Contagem |
|---:|---|---|---:|
| 1 | `GET` | `/dvwa/login.php` | 272 |
| 2 | `GET` | `/` | 75 |
| 3 | `OPTIONS` | `/` | 67 |
| 4 | `GET` | `/favicon.ico` | 25 |
| 5 | `PROPFIND` | `/` | 15 |
| 6 | `POST` | `/` | 12 |
| 7 | `GET` | `/dvwa/dvwa/images/login_logo.png` | 8 |
| 8 | `GET` | `/dvwa/vulnerabilities/exec/?ip=127.0.0.1%3Bcat%20/etc/passwd&Submit=Submit` | 8 |
| 9 | `GET` | `/dvwa/dvwa/css/login.css` | 8 |
| 10 | `POST` | `/sdk` | 7 |

---

## Análise 2: Quase-duplicatas e Vazamento

Removendo `Stime`, `Ltime`, `sport` e identificadores, e arredondando features numéricas contínuas para 3 algarismos significativos:

| Métrica | Valor |
|---|---:|
| Total de linhas analisadas | 32.672 |
| Quase-duplicatas totais | 25.764 (78,86%) |
| Quase-duplicatas em Benigno (`Label=0`) | 14,20% |
| Quase-duplicatas em Ataque (`Label=1`) | 92,65% |
| Vazamento no split aleatório 80/20 | **80,83%** do teste presente no treino |
| Vazamento no split temporal 80/20 | **12,65%** do teste presente no treino |

### Top 5 maiores grupos repetidos
| `proto` | `dsport` | `state` | `service` | `Label` | Contagem |
|---|---:|---|---|---:|---:|
| TCP | 53 | `new` | `none` | 1 | 16.143 |
| UDP | 5355 | `new` | `failed` | 1 | 195 |
| IPv6-ICMP | -1 | `new` | `none` | 1 | 141 |
| UDP | 5355 | `new` | `failed` | 1 | 131 |
| UDP | 5355 | `new` | `failed` | 1 | 120 |

---

## Análise 3: Separabilidade por Artefato (Baselines Triviais)

O split temporal 70/30 resultou **degenerado** (uma classe ausente no teste), portanto foi utilizado **`GroupKFold` (5 folds) por blocos de 5 minutos**.

| Modelo | Algoritmo | F1 (Ataque) | Recall (Ataque) | FPR | PR-AUC (Ataque) | PR-AUC (Benigno) | Matriz de Confusão `[[TN, FP], [FN, TP]]` |
|---|---|---:|---:|---:|---:|---:|---|
| **A**: `proto, dsport, state` | RF | 0,9764 | 0,9602 | 0,0313 | 0,9975 | 0,9200 | `[[5566, 180], [1071, 25855]]` |
| **A**: `proto, dsport, state` | LogReg | 0,9769 | 0,9617 | 0,0331 | 0,9974 | 0,9203 | `[[5556, 190], [1032, 25894]]` |
| **B**: A + `service` | RF | 0,9757 | 0,9590 | 0,0313 | 0,9977 | 0,9228 | `[[5566, 180], [1105, 25821]]` |
| **B**: A + `service` | LogReg | 0,9757 | 0,9588 | 0,0305 | 0,9978 | 0,9232 | `[[5571, 175], [1110, 25816]]` |
| **C**: Todas do contrato | RF | 0,9867 | 0,9796 | 0,0278 | 0,9963 | 0,9688 | `[[5586, 160], [549, 26377]]` |
| **C**: Todas do contrato | LogReg | 0,9804 | 0,9676 | 0,0298 | 0,9986 | 0,9829 | `[[5575, 171], [872, 26054]]` |
| **D**: C sem `dsport` | RF | 0,9869 | 0,9801 | 0,0282 | 0,9963 | 0,9688 | `[[5584, 162], [537, 26389]]` |
| **D**: C sem `dsport` | LogReg | 0,9788 | 0,9648 | 0,0308 | **0,9987** | 0,9826 | `[[5569, 177], [947, 25979]]` |

**Conclusão explícita**: **Sim**, o Modelo A (`F1 = 0,9769`, `PR-AUC = 0,9975`) chega muito perto do Modelo C (`F1 = 0,9867`, `PR-AUC = 0,9986`), confirmando que o dataset é **fortemente separável por artefato de laboratório** (porta/protocolo/estado).

---

## Análise 4: Métricas Realistas de Prevalência

Usando o melhor modelo por PR-AUC (**Modelo D — Regressão Logística**, `PR-AUC = 0,9987`):

| Recall Alvo | FPR Observado |
|---:|---:|
| 90% | 0,035% (0,000348) |
| 95% | 2,141% (0,021406) |
| 99% | 4,699% (0,046989) |

Fórmula da precisão esperada para prevalência $p$ (com $\text{TPR} = 0{,}95$ e $\text{FPR} = 0{,}021406$):
$$\text{Precision}(p) = \frac{\text{TPR} \cdot p}{\text{TPR} \cdot p + \text{FPR} \cdot (1 - p)}$$

| Prevalência de Ataque ($p$) | Precisão Esperada |
|---:|---:|
| 50% | 97,80% |
| 10% | 83,14% |
| 1% | 30,95% |
| 0,1% | **4,25%** |

![Curva Precision-Recall](img/pr_curve.png)
![FPR vs Recall](img/fpr_vs_recall.png)

---

## Análise 5: Generalização por Tipo de Ataque

O dataset **não possui coluna de tipo de ataque**. Como proposta provisória (não é rótulo verdadeiro), aplicou-se `KMeans (k=4)` sobre `dsport, dur, Spkts, Dpkts` nos 26.926 fluxos de ataque:

> **Resultado descartado:** os clusters (26.049, 1, 1 e 875 fluxos) não segmentam os ataques de forma útil. Um único cluster concentra ~97% dos fluxos, então esta segmentação não deve ser usada para avaliar generalização por tipo de ataque.

| Cluster Provisório | Contagem | Proto Dominante | `dsport` Mediana | `dur` Mediana (s) |
|---:|---:|---|---:|---:|
| 0 | 26.049 | TCP | 53 | 15,00 |
| 1 | 1 | TCP | 80 | 281,64 |
| 2 | 1 | UDP | 67 | 25.815,18 |
| 3 | 875 | TCP | 49.154 | 2,00 |

Em paralelo, um **IsolationForest** treinado apenas com tráfego benigno do período inicial (70% iniciais dos benignos) avaliado nos ataques obteve:
- **ROC-AUC**: `0,9305`
- **PR-AUC**: `0,9894`
- **Recall @ FPR = 5%**: **`15,02%`** (muito baixo, indicando dificuldade de detecção puramente não-supervisionada com esse corte).

---

## Análise 6: Perfil do Tráfego Benigno

| Métrica | Valor |
|---|---:|
| Total de benignos | 5.746 |
| Benignos únicos após remoção de quase-duplicatas | 4.930 |
| Protocolos | TCP: 5.538 (96,38%), UDP: 173 (3,01%), IPv6-ICMP: 35 (0,61%) |
| Serviços | `http`: 5.528 (96,21%), `failed`: 158, `none`: 36, `dhcp`: 15, `ssh`: 9 |
| Portas de destino (`dsport`) | `80`: 5.525 (96,15%), `5355`: 84, `-1`: 39, `5353`: 38, `137`: 19, `138`: 17 |
| Tráfego periódico de infraestrutura | **3,62%** (DHCP, mDNS 5353, LLMNR 5355, NetBIOS 137/138, ICMPv6) |
| IPs distintos (origem / destino) | 18 `srcip` / 41 `dstip` |
| IP de origem dominante nos ataques | `192.168.56.1` (23.336 fluxos = 86,67% dos ataques) |
| IPs presentes em ambos (benigno e ataque) | 8 IPs (`192.168.56.1`, `192.168.56.100`, `192.168.56.101`, `192.168.56.102`, `0.0.0.0`, `::`, e 2 IPv6 link-local) |

---

## Riscos e Recomendações (por gravidade)

1. **[CRÍTICO] Separação por artefato de laboratório (`dsport`/`proto`/`state`)**
   - *Evidência*: Modelo A (`proto, dsport, state`) atinge `F1 = 0,9769` vs `0,9867` do completo; 96,15% dos benignos estão na porta 80 (`http`) e 60%+ dos ataques em TCP/53 (`new`).
   - *O que fazer*: Coletar tráfego benigno diverso (DNS, HTTPS, SSH, SMB) e ataques em portas variadas, e avaliar modelos sem `dsport`/`service` como teste de estresse.

2. **[CRÍTICO] Explosão de quase-duplicatas e vazamento de dados**
   - *Evidência*: 78,86% do dataset são quase-duplicatas (92,65% dos ataques); split aleatório 80/20 vaza **80,83%** do teste.
   - *O que fazer*: Deduplicar por chave de fluxo arredondada antes do treino ou usar validação estritamente agrupada/temporal (`GroupKFold` por janela de tempo ou sessão).

3. **[ALTO] Split temporal degenerado e ausência de rótulo de tipo de ataque**
   - *Evidência*: Split temporal 70/30 deixou uma classe ausente no teste; não há coluna de família de ataque.
   - *O que fazer*: Capturar sessões onde benigno e ataque coexistam em toda a linha do tempo e preservar a categoria do ataque do Suricata/gerador no CSV.

4. **[ALTO] Baixa precisão em prevalência realista**
   - *Evidência*: Com FPR = 2,14% (para recall 95%), a precisão cai para **4,25%** a 0,1% de prevalência.
   - *O que fazer*: Calibrar limiares para FPR < 0,05% e usar o modelo de ML em cascata com regras do Suricata, não como filtro único.

5. **[MÉDIO] Perda de ataques FTP/DHCP na filtragem por `dur`**
   - *Evidência*: 1.820 ataques excluídos por `dur` ausente, incluindo 1.084 na porta 21 (FTP) e 479 em DHCP (67/68).
   - *O que fazer*: Recuperar o evento de fluxo correspondente a esses registros (pelo `flow_id` do `eve.json` ou reprocessando o PCAP). **Não preencher `dur` com zero**: esses registros não têm dados de fluxo (`state = none`), e valores inventados distorceriam as features.
