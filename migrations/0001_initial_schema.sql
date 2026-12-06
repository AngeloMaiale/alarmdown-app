-- Alarmdown - Phase 0 Initial PostgreSQL 16 Schema

-- ---------------------------------------------------------------------------
-- 1. Enums
-- ---------------------------------------------------------------------------
CREATE TYPE organization_role AS ENUM ('owner', 'worker', 'viewer');

CREATE TYPE monitor_status AS ENUM (
    'PENDING',
    'UP',
    'DEGRADED',
    'UNCONFIRMED',
    'DOWN',
    'PAUSED',
    'MAINTENANCE'
);

CREATE TYPE check_status AS ENUM ('UP', 'DEGRADED', 'DOWN');

CREATE TYPE alert_channel_type AS ENUM ('telegram', 'email', 'webhook');

CREATE TYPE http_method AS ENUM ('GET', 'HEAD', 'POST', 'PUT', 'OPTIONS');

-- ---------------------------------------------------------------------------
-- 2. Trigger helper for updated_at
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- ---------------------------------------------------------------------------
-- 3. Identity & Multi-Tenancy
-- ---------------------------------------------------------------------------
CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(120) NOT NULL,
    slug VARCHAR(120) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name VARCHAR(150) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE organization_members (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role organization_role NOT NULL,
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, user_id)
);

CREATE INDEX idx_organization_members_user_id ON organization_members (user_id);

CREATE TABLE api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    name VARCHAR(120) NOT NULL,
    key_prefix VARCHAR(24) NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    scopes TEXT[] NOT NULL CHECK (cardinality(scopes) >= 1),
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_api_keys_org_active
    ON api_keys (organization_id)
    WHERE revoked_at IS NULL;

-- ---------------------------------------------------------------------------
-- 4. Monitors
-- ---------------------------------------------------------------------------
CREATE TABLE monitors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,

    -- Identificación y petición HTTP
    name VARCHAR(150) NOT NULL,
    url TEXT NOT NULL,
    method http_method NOT NULL DEFAULT 'GET',
    headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    body TEXT,
    follow_redirects BOOLEAN NOT NULL DEFAULT TRUE,

    -- Criterios de validación
    expected_status_codes INT[] NOT NULL DEFAULT ARRAY[200] CHECK (cardinality(expected_status_codes) >= 1),
    keyword TEXT,
    keyword_should_exist BOOLEAN NOT NULL DEFAULT TRUE,
    verify_ssl BOOLEAN NOT NULL DEFAULT TRUE,

    -- Tiempos, umbrales y programación
    interval_seconds INT NOT NULL DEFAULT 60 CHECK (interval_seconds >= 10),
    timeout_ms INT NOT NULL DEFAULT 10000 CHECK (timeout_ms > 0 AND timeout_ms <= 60000),
    degraded_threshold_ms INT NOT NULL DEFAULT 2000 CHECK (degraded_threshold_ms > 0),
    confirmation_retries INT NOT NULL DEFAULT 1 CHECK (confirmation_retries >= 0),
    recovery_threshold INT NOT NULL DEFAULT 2 CHECK (recovery_threshold >= 1),
    failure_region_threshold INT NOT NULL DEFAULT 1 CHECK (failure_region_threshold >= 1),

    -- Distribución geográfica
    regions TEXT[] NOT NULL DEFAULT ARRAY['us-east-1'] CHECK (cardinality(regions) >= 1),

    -- Enrutamiento de alertas (TRUE = todos los canales habilitados de la organización activos por defecto)
    notify_all_channels BOOLEAN NOT NULL DEFAULT TRUE,

    -- Estado vigente
    current_status monitor_status NOT NULL DEFAULT 'PENDING',
    consecutive_successes INT NOT NULL DEFAULT 0 CHECK (consecutive_successes >= 0),
    consecutive_failures INT NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    last_checked_at TIMESTAMPTZ,
    next_check_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_status_change_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_monitors_keyword_not_head CHECK (keyword IS NULL OR method <> 'HEAD')
);

CREATE INDEX idx_monitors_org_id ON monitors (organization_id);
CREATE INDEX idx_monitors_due_checks
    ON monitors (next_check_at)
    WHERE current_status <> 'PAUSED';

-- ---------------------------------------------------------------------------
-- 5. Partitioned Check History (check_results)
-- ---------------------------------------------------------------------------
CREATE TABLE check_results (
    id BIGSERIAL NOT NULL,
    monitor_id UUID NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    region VARCHAR(50) NOT NULL,
    checked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status check_status NOT NULL,
    status_code SMALLINT,
    response_time_ms INT NOT NULL CHECK (response_time_ms >= 0),
    error_message TEXT,
    PRIMARY KEY (id, checked_at)
) PARTITION BY RANGE (checked_at);

CREATE INDEX idx_check_results_monitor_checked_at
    ON check_results (monitor_id, checked_at DESC);

CREATE OR REPLACE FUNCTION create_check_results_monthly_partition(target_month DATE)
RETURNS VOID AS $$
DECLARE
    month_start TIMESTAMPTZ := (date_trunc('month', target_month)::timestamp AT TIME ZONE 'UTC');
    month_end TIMESTAMPTZ := ((date_trunc('month', target_month) + INTERVAL '1 month')::timestamp AT TIME ZONE 'UTC');
    partition_name TEXT := format('check_results_%s', to_char(date_trunc('month', target_month), 'YYYY_MM'));
BEGIN
    EXECUTE format(
        'CREATE TABLE IF NOT EXISTS %I PARTITION OF check_results FOR VALUES FROM (%L) TO (%L)',
        partition_name,
        month_start,
        month_end
    );
END;
$$ LANGUAGE plpgsql;

DO $$
BEGIN
    PERFORM create_check_results_monthly_partition(CURRENT_DATE);
    PERFORM create_check_results_monthly_partition((CURRENT_DATE + INTERVAL '1 month')::DATE);
END $$;

CREATE TABLE check_results_default PARTITION OF check_results DEFAULT;

-- ---------------------------------------------------------------------------
-- 6. Incidents
-- ---------------------------------------------------------------------------
CREATE TABLE incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    monitor_id UUID NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    cause TEXT NOT NULL,
    CONSTRAINT chk_incidents_resolved_after_started
        CHECK (resolved_at IS NULL OR resolved_at >= started_at)
);

CREATE UNIQUE INDEX uq_incidents_one_open_per_monitor
    ON incidents (monitor_id)
    WHERE resolved_at IS NULL;

CREATE INDEX idx_incidents_monitor_started_at
    ON incidents (monitor_id, started_at DESC);

-- ---------------------------------------------------------------------------
-- 7. Organization Maintenance Windows (one-time & recurring)
-- ---------------------------------------------------------------------------
CREATE TABLE maintenance_windows (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(150) NOT NULL,
    timezone VARCHAR(64) NOT NULL DEFAULT 'UTC',
    is_recurring BOOLEAN NOT NULL DEFAULT FALSE,
    cron_expression VARCHAR(100),
    duration_minutes INT CHECK (duration_minutes IS NULL OR duration_minutes > 0),
    starts_at TIMESTAMPTZ,
    ends_at TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_maintenance_window_schedule CHECK (
        (is_recurring = TRUE AND cron_expression IS NOT NULL AND duration_minutes IS NOT NULL)
        OR
        (is_recurring = FALSE AND starts_at IS NOT NULL AND ends_at IS NOT NULL AND ends_at > starts_at)
    )
);

CREATE INDEX idx_maintenance_windows_org_active
    ON maintenance_windows (organization_id)
    WHERE is_active = TRUE;

-- ---------------------------------------------------------------------------
-- 8. Alert Channels & Monitor Channel Routing
-- ---------------------------------------------------------------------------
CREATE TABLE alert_channels (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(120) NOT NULL,
    channel_type alert_channel_type NOT NULL,
    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_alert_channels_org_enabled
    ON alert_channels (organization_id)
    WHERE is_enabled = TRUE;

CREATE TABLE monitor_alert_channels (
    monitor_id UUID NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    alert_channel_id UUID NOT NULL REFERENCES alert_channels(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (monitor_id, alert_channel_id)
);

CREATE INDEX idx_monitor_alert_channels_channel_id
    ON monitor_alert_channels (alert_channel_id);

-- ---------------------------------------------------------------------------
-- 9. Updated-at Triggers
-- ---------------------------------------------------------------------------
CREATE TRIGGER trg_organizations_updated_at
    BEFORE UPDATE ON organizations
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_monitors_updated_at
    BEFORE UPDATE ON monitors
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_maintenance_windows_updated_at
    BEFORE UPDATE ON maintenance_windows
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_alert_channels_updated_at
    BEFORE UPDATE ON alert_channels
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
