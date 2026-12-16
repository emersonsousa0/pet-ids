# services/inference/

Inferência: consome fluxos do Redis Streams (`ids:flows`), valida features com Pydantic, carrega o modelo aprovado do MLflow e publica a classificação em `ids:ml_predictions` (fluxos inválidos são rejeitados e registrados em `ids:invalid_flows`).

Tasks relacionadas: IDS 17, 36.
