# Comparação de Modelos para NIDS — Tarefa IDS 10

- **Tarefa:** `IDS 10` (Frente ML)
- **Modelos avaliados:** Random Forest, XGBoost, LightGBM, CatBoost e Isolation Forest
- **Seed padrão:** `random_state = 42`

## Etapa 1: Escopo, Higiene de Features e Divisão do Dataset

### 1. Decisões registradas e justificativas
- **Formulação binária (`Label`: `0` = benigno, `1` = ataque):** adotada como base comum para os 5 algoritmos, permitindo comparar detectores supervisionados com o Isolation Forest sob a mesma definição de alvo e métrica de avaliação.
- **Uso do `Dataset_completo.csv`:** mantém a escolha do grupo para o experimento completo (368.017 linhas originais), registrando as características estruturais já mapeadas no `features_contract_v0.yaml` e na `ADR-001-extrator.md` (múltiplos blocos A/B/C, sentinelas em vez de nulos textuais e predominância da classe `1`).
- **Remoção de identificadores e colunas críticas:** `srcip`, `sport`, `dstip`, `dsport`, `Stime`, `Ltime` (e `id`, se presente) são removidos para evitar memorização da rede/captura; colunas constantes, com bug no CSV completo ou sem correspondência confiável no fluxo/evento (`is_sm_ips_ports`, `trans_depth`, `res_bdy_len`, `sttl`, `swin`, `stcpb`, `dtcpb`, `synack`, `ackdat`, `ct_state_ttl`, `service`) ficam fora do conjunto inicial para evitar ruído e vazamento de semântica.
- **Divisão estratificada (`80%` treino / `20%` teste, `stratify=y`, `random_state=42`):** separa o conjunto de teste antes de qualquer ajuste ou busca de hiperparâmetros, mantendo consistência com o baseline existente no repositório.

### 2. Artefatos da Etapa 1
- Script: `scripts/prepara_dados_ids10.py`
- Manifesto de auditoria: `docs/metrics/ids10_split_manifest.json`
- Splits locais (não versionados): `data/processed/ids10/train_ids10.csv` e `data/processed/ids10/test_ids10.csv`

## Etapa 2: Pipeline de Pré-processamento Livre de Vazamento
*(A preencher na próxima etapa)*