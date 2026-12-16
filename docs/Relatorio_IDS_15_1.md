> **Status: dados de desenvolvimento.** Os rótulos do dataset são consistentes com atribuição por janela de tempo (ver `ids-15-1-auditoria_rotulos_campanhas.md`). Estes números servem para desenvolver o pipeline e **não devem ser reportados como resultado do modelo**.

# Relatório de Análise e Preparação do Dataset — IDS 15.1

## 1. Visão Geral

- **Dataset original:** `data/Dataset_resumido.csv` (preservado intacto)
- **Dataset tratado:** `data/Dataset_fluxo_ml.csv`
- **Script reproduzível:** `scripts/prepara_dataset.py`

## 2. Quantidade de Registros e Distribuição de Classes

| Métrica | Dataset Original | Dataset Tratado (Fluxo) |
| :--- | :---: | :---: |
| **Total de registros** | 55.826 | 32.672 |
| **Total de colunas** | 25 | 16 (15 features + `Label`) |
| **Registros duplicados** | 5.572 | 0 |
| **Label `1` (ataque)** | 29.546 (52,93%) | 26.926 (82,41%) |
| **Label `0` (benigno)** | 26.280 (47,07%) | 5.746 (17,59%) |

### Separação dos tipos de eventos no dataset original

1. **Registros completos de fluxo (`dur` presente):** 32.672 registros (mantidos).
2. **Eventos HTTP (`trans_depth` / `res_bdy_len` presentes, `dur` nulo):** 21.233 registros (excluídos desta versão focada em fluxo; preservados no original).
3. **Outros eventos sem fluxo completo (`dur` nulo e `trans_depth` nulo):** 1.921 registros (197 com `sbytes`/`Stime` sem `dur`/`Ltime` e 1.724 sem métricas de fluxo; excluídos por incompletude de fluxo).

> **Observação:** A mudança na proporção de classes (`Label 0` de 47,07% para 17,59%) ocorre porque grande parte do tráfego benigno no dataset original está concentrada nos eventos HTTP, que foram separados para não misturar granularidades distintas no treinamento.

## 3. Features Mantidas e Removidas

### Features mantidas (15 + `Label`)

- **Categóricas / discretas:** `proto`, `state`, `service`, `ct_state_ttl`, `synack`, `ackdat`
- **Numéricas de fluxo:** `dur`, `sbytes`, `dbytes`, `Sload`, `Dload`, `Spkts`, `Dpkts`, `smeansz`, `dmeansz`
- **Variável-alvo:** `Label` (`0` = benigno, `1` = ataque)

### Colunas removidas (9) e justificativas

| Coluna | Justificativa |
| :--- | :--- |
| `is_sm_ips_ports` | Constante (`0` em 100% dos registros). |
| `trans_depth` | Específica de requisições HTTP (métodos GET/POST/etc.); 100% nula no subconjunto de fluxo. |
| `res_bdy_len` | Contém URLs/caminhos HTTP no dataset atual; 100% nula no subconjunto de fluxo. |
| `srcip`, `dstip` | Identificadores de IP que causam overfitting à topologia/infraestrutura. |
| `sport`, `dsport` | Portas de sessão (alta cardinalidade; nulas em 480 registros ICMP/IPv6-ICMP). |
| `Stime`, `Ltime` | Timestamps absolutos de início/fim, não generalizáveis como features. |

## 4. Tratamentos Aplicados

- **Filtragem de fluxo:** mantidos apenas os 32.672 registros com `dur` não nulo.
- **`synack` e `ackdat`:** convertidos de `True`/`NaN` para `1`/`0` (`int64`), pois `NaN` indica ausência do evento.
- **`service` e `ct_state_ttl`:** valores ausentes preenchidos com `"none"` (24.777 em `service`; 2.202 em `ct_state_ttl`, correspondendo majoritariamente a UDP/ICMP/IPv6-ICMP) para preservar os registros sem imputação numérica artificial.
- **`Label`:** mantida intacta sem alteração de rótulos ou balanceamento artificial.

## 5. Compatibilidade com o Pipeline do Suricata

- No estado atual do repositório, `services/suricata/` e `services/inference/` contêm apenas `README.md` (pipeline de extração em tempo real ainda não implementado).
- Portanto, **a compatibilidade em produção não está garantida automaticamente**: quando o parser de `eve.json` do Suricata for implementado, será necessário validar se campos derivados (`Sload`, `Dload`, `smeansz`, `dmeansz`, `ct_state_ttl`, `synack`, `ackdat`) podem ser calculados de forma idêntica a partir dos eventos `flow` e `tcp` do Suricata.

## 6. Problemas Encontrados e Pendências para Validação

1. **Origem dos rótulos (`Label`):** confirmar como os rótulos `0` e `1` foram gerados na coleta original.
2. **Semântica de `ct_state_ttl`:** no dataset, apresenta valores textuais de estado (`syn_sent`, `closed`, `fin_wait2`, `close_wait`, `established`) em vez de códigos numéricos TTL; validar mapeamento exato com o Suricata.
3. **Semântica de `synack` e `ackdat`:** no dataset aparecem como booleanos (`True`/`NaN`) em vez de tempos contínuos de handshake; validar se o pipeline de inferência produzirá flags ou latências.
4. **Desbalanceamento no subconjunto de fluxo:** 82,41% de classe `1` vs 17,59% de classe `0` — avaliar uso de `class_weight` ou métricas adequadas (PR-AUC, F1) na etapa de treinamento.
