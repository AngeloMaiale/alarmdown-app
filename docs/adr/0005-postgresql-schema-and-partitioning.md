# ADR 0005: Esquema PostgreSQL, Particionamiento Nativo e Integridad de Datos

- **Estado:** Aceptado
- **Fecha:** 2026-12-06

## Contexto

El modelo relacional de Alarmdown debe soportar múltiples organizaciones por usuario, API Keys auditables con *scopes* propios, configuración HTTP y umbrales personalizables por monitor, alta tasa de escritura en el historial de chequeos (`check_results`), unicidad de incidentes abiertos y ventanas de mantenimiento recurrentes a nivel de organización.

## Decisión

1. **Identidad multi-organización y API Keys:**
   - Un usuario (`users`) puede pertenecer a múltiples organizaciones mediante `organization_members` con su rol (`owner`, `worker`, `viewer`).
   - `api_keys` pertenece a una organización, usa `scopes TEXT[]` propios e incluye `expires_at`, `last_used_at` y `revoked_at` para auditoría y revocación sin almacenar el secreto en texto plano (`key_prefix` + `key_hash`).
2. **Claves primarias diferenciadas (`UUID` vs `BIGSERIAL`):**
   - Las entidades de negocio (`organizations`, `users`, `api_keys`, `monitors`, `incidents`, `maintenance_windows`, `alert_channels`) usan `UUID` (`gen_random_uuid()`).
   - `check_results` usa `BIGSERIAL` junto con `checked_at` en su clave primaria compuesta `(id, checked_at)` para mantener índices compactos y permitir particionamiento nativo.
3. **Particionamiento nativo en `check_results`:**
   - `check_results` se particiona por rango mensual (`PARTITION BY RANGE (checked_at)`), con función helper `create_check_results_monthly_partition(DATE)` y partición `check_results_default` como respaldo.
4. **Configuración e histéresis por monitor (`monitors`):**
   - Configuración HTTP completa (`name`, `url`, `method`, `headers`, `body`, `follow_redirects`), validación (`expected_status_codes`, `keyword`, `keyword_should_exist`, `verify_ssl`), programación/umbrales configurables (`interval_seconds`, `timeout_ms`, `degraded_threshold_ms`, `confirmation_retries`, `recovery_threshold`, `failure_region_threshold`) y `regions TEXT[]`.
   - Se prohíbe `keyword` cuando `method = 'HEAD'` mediante restricción `CHECK`.
5. **Unicidad de incidente abierto (`incidents`):**
   - Índice único parcial `uq_incidents_one_open_per_monitor` sobre `incidents(monitor_id) WHERE resolved_at IS NULL` para garantizar a nivel de base de datos que un monitor nunca tenga dos incidentes abiertos simultáneamente.
6. **Mantenimiento y enrutamiento de canales de alerta:**
   - `maintenance_windows` aplica a nivel de organización y soporta tanto ventanas puntuales (`starts_at`, `ends_at`) como recurrentes (`is_recurring`, `cron_expression`, `duration_minutes`, `timezone`).
   - `alert_channels` unifica Telegram, Email SES y Webhooks HMAC mediante `channel_type` + `config JSONB`.
   - Por defecto, cada monitor tiene `notify_all_channels = TRUE` (todos los canales habilitados de su organización activos por defecto); cuando el usuario selecciona canales específicos (`notify_all_channels = FALSE`), se resuelve a través de `monitor_alert_channels`.

## Diagrama Entidad-Relación

```mermaid
erDiagram
    organizations ||--o{ organization_members : "has"
    users ||--o{ organization_members : "joins"
    organizations ||--o{ api_keys : "issues"
    users ||--o{ api_keys : "creates"
    organizations ||--o{ monitors : "owns"
    organizations ||--o{ maintenance_windows : "schedules"
    organizations ||--o{ alert_channels : "configures"
    monitors ||--o{ check_results : "records (partitioned)"
    monitors ||--o{ incidents : "opens"
    monitors ||--o{ monitor_alert_channels : "selects"
    alert_channels ||--o{ monitor_alert_channels : "receives"
```

## Consecuencias

- Las particiones mensuales permiten retener o archivar históricos antiguos de `check_results` con `DROP/DETACH PARTITION` sin bloquear la tabla activa.
- La integridad crítica (un incidente abierto por monitor, `HEAD` incompatible con `keyword`, validez de ventanas de mantenimiento) queda garantizada en PostgreSQL además de la capa de aplicación.
- La creación de particiones futuras (`create_check_results_monthly_partition`) deberá programarse periódicamente antes del cambio de mes.
