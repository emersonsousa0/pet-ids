BEGIN;
CREATE TABLE IF NOT EXISTS flows (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    src_ip INET,
    src_port INTEGER CHECK (src_port BETWEEN 0 AND 65535),
    dst_ip INET,
    dst_port INTEGER CHECK (dst_port BETWEEN 0 AND 65535),
    protocol TEXT,
    started_at TIMESTAMPTZ,
    ended_at TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (ended_at IS NULL OR started_at IS NULL OR ended_at >= started_at)
);

CREATE TABLE IF NOT EXISTS alerts (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    flow_id BIGINT REFERENCES flows(id) ON DELETE SET NULL,
    source TEXT NOT NULL CHECK (source IN ('suricata', 'ml')),
    signature TEXT,
    description TEXT,
    severity TEXT,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE TABLE IF NOT EXISTS model_versions (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    model_name TEXT NOT NULL,
    version TEXT NOT NULL,
    artifact_path TEXT,
    metrics JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (model_name, version)
);

CREATE INDEX IF NOT EXISTS idx_flows_started_at
    ON flows (started_at);

CREATE INDEX IF NOT EXISTS idx_alerts_flow_id
    ON alerts (flow_id);

CREATE INDEX IF NOT EXISTS idx_alerts_occurred_at
    ON alerts (occurred_at);

CREATE INDEX IF NOT EXISTS idx_alerts_source
    ON alerts (source);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO schema_migrations (version)
VALUES ('001_initial_schema')
ON CONFLICT (version) DO NOTHING;
COMMIT;