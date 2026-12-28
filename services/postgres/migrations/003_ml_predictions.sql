-- IDS 23: guarda toda predicao de ML, inclusive as abaixo do limiar (que nao viram alerta).
-- Sem isso o banco so conhece os fluxos anomalos, e nao ha como calcular a proporcao
-- normal x anomalo nem a concordancia regras x ML.
BEGIN;

CREATE TABLE IF NOT EXISTS ml_predictions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    flow_id BIGINT REFERENCES flows(id) ON DELETE SET NULL,
    model_version_id BIGINT NOT NULL REFERENCES model_versions(id),
    score DOUBLE PRECISION NOT NULL CHECK (score BETWEEN 0 AND 1),
    threshold DOUBLE PRECISION NOT NULL CHECK (threshold BETWEEN 0 AND 1),
    -- Mesma regra que decide o alerta (score >= limiar), com o limiar vigente na gravacao.
    is_anomaly BOOLEAN NOT NULL GENERATED ALWAYS AS (score >= threshold) STORED,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    stream_message_id TEXT NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_ml_predictions_occurred_at
    ON ml_predictions (occurred_at);

CREATE INDEX IF NOT EXISTS idx_ml_predictions_flow_id
    ON ml_predictions (flow_id);

INSERT INTO schema_migrations (version)
VALUES ('003_ml_predictions')
ON CONFLICT (version) DO NOTHING;

COMMIT;
