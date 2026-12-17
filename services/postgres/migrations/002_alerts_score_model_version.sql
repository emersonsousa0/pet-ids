-- IDS 20: o alerta passa a guardar score, versao do modelo e a mensagem de origem.
-- Requer PostgreSQL 15+ (NULLS NOT DISTINCT); o docker-compose usa a 16.
BEGIN;

ALTER TABLE alerts
    ADD COLUMN IF NOT EXISTS score DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS model_version_id BIGINT
        REFERENCES model_versions(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS stream_message_id TEXT;

-- flow_id do Suricata (eve.json): chave exata que liga alerta de regra, features e predicao de ML.
ALTER TABLE flows
    ADD COLUMN IF NOT EXISTS external_flow_id TEXT;

-- Alerta de ML sempre diz qual modelo e qual score o gerou.
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'alerts_ml_requires_model'
    ) THEN
        ALTER TABLE alerts ADD CONSTRAINT alerts_ml_requires_model
            CHECK (source <> 'ml' OR (model_version_id IS NOT NULL AND score IS NOT NULL));
    END IF;
END $$;

-- Idempotencia: reprocessar a mesma mensagem do stream nao duplica o alerta.
CREATE UNIQUE INDEX IF NOT EXISTS ux_alerts_source_stream_message
    ON alerts (source, stream_message_id)
    WHERE stream_message_id IS NOT NULL;

-- Com flow_id, o fluxo e identificado por ele (regra, features e ML compartilham a mesma linha).
CREATE UNIQUE INDEX IF NOT EXISTS ux_flows_external_flow_id
    ON flows (external_flow_id)
    WHERE external_flow_id IS NOT NULL;

-- (Recria o indice caso uma versao anterior desta migracao ja tenha sido aplicada.)
DROP INDEX IF EXISTS ux_flows_tuple;

-- Sem flow_id, cai-se na 5-tupla + inicio. Parcial para nao conflitar com fluxos que tem flow_id.
CREATE UNIQUE INDEX IF NOT EXISTS ux_flows_tuple
    ON flows (src_ip, src_port, dst_ip, dst_port, protocol, started_at)
    NULLS NOT DISTINCT
    WHERE external_flow_id IS NULL;

CREATE INDEX IF NOT EXISTS idx_alerts_model_version_id
    ON alerts (model_version_id);

INSERT INTO schema_migrations (version)
VALUES ('002_alerts_score_model_version')
ON CONFLICT (version) DO NOTHING;

COMMIT;
