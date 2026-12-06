# ADR 0006: Contratos JSON de Colas SQS, Firma HMAC de Webhooks y API REST v1

- **Estado:** Aceptado
- **Fecha:** 2026-12-06

## Contexto

Los servicios de Alarmdown (`api`, `scheduler`, `probe-worker`, `evaluator`, `alert-dispatcher`) se comunican de forma asíncrona a través de tres colas SQS y exponen una API HTTP v1 multi-organización. Se requiere versionar los mensajes con trazabilidad de punta a punta, aislar al `probe-worker` de PostgreSQL, proteger los secretos de canales de alerta y estandarizar autenticación, RBAC y *scopes*.

## Decisión

### 1. Envoltorio Común (`EventEnvelope<T>`)

Todos los mensajes publicados en `check-jobs`, `check-results` y `alert-events` comparten la misma estructura base:

```json
{
  "schema_version": 1,
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "trace_id": "0af7651916cd43dd8448eb211c80319c",
  "emitted_at": "2026-12-06T16:20:00Z",
  "payload": {}
}
```

### 2. Contratos por Cola SQS

#### A. `check-jobs` (`scheduler` / `evaluator` → `probe-worker`)
El `payload` se separa explícitamente en dos bloques:
- `execution`: metadatos de ejecución y orquestación (`monitor_id`, `organization_id`, `target_region`, `scheduled_at`, `is_confirmation`, `attempt`).
- `http_config`: configuración HTTP y reglas de validación que el `probe-worker` necesita para evaluar la URL sin consultar PostgreSQL.

```json
{
  "execution": {
    "monitor_id": "11111111-1111-1111-1111-111111111111",
    "organization_id": "22222222-2222-2222-2222-222222222222",
    "target_region": "us-east-1",
    "scheduled_at": "2026-12-06T16:20:00Z",
    "is_confirmation": false,
    "attempt": 1
  },
  "http_config": {
    "url": "https://api.example.com/health",
    "method": "GET",
    "headers": { "User-Agent": "Alarmdown/1.0" },
    "body": null,
    "follow_redirects": true,
    "expected_status_codes": [200],
    "keyword": "\"status\":\"ok\"",
    "keyword_should_exist": true,
    "verify_ssl": true,
    "timeout_ms": 10000,
    "degraded_threshold_ms": 2000
  }
}
```

#### B. `check-results` (`probe-worker` → `evaluator`)
`probe-worker` clasifica directamente el resultado puntual (`UP`, `DEGRADED`, `DOWN`) aplicando las reglas recibidas en `http_config`.

```json
{
  "monitor_id": "11111111-1111-1111-1111-111111111111",
  "organization_id": "22222222-2222-2222-2222-222222222222",
  "region": "us-east-1",
  "checked_at": "2026-12-06T16:20:01Z",
  "status": "UP",
  "status_code": 200,
  "response_time_ms": 142,
  "error_message": null,
  "is_confirmation": false,
  "attempt": 1
}
```

#### C. `alert-events` (`evaluator` → `alert-dispatcher`)
Siguiendo la **Opción A**, el mensaje transporta únicamente los metadatos del evento de alerta; `alert-dispatcher` consulta PostgreSQL (`alert_channels` / `monitor_alert_channels`) para obtener destinos y secretos configurados sin exponer credenciales en las colas SQS.

```json
{
  "organization_id": "22222222-2222-2222-2222-222222222222",
  "monitor_id": "11111111-1111-1111-1111-111111111111",
  "monitor_name": "API de Pagos - Producción",
  "incident_id": "33333333-3333-3333-3333-333333333333",
  "alert_type": "DOWN",
  "previous_status": "UNCONFIRMED",
  "new_status": "DOWN",
  "cause": "HTTP 502 Bad Gateway",
  "occurred_at": "2026-12-06T16:20:10Z"
}
```

### 3. Firma HMAC-SHA256 para Webhooks

Cada entrega webhook incluye:
- `X-Alarmdown-Delivery-Id`: UUID único de la entrega (`delivery_id`).
- `X-Alarmdown-Timestamp`: Epoch UNIX en segundos.
- `X-Alarmdown-Signature`: `sha256=<hex_hmac_sha256>`

La cadena firmada es `"{delivery_id}.{timestamp}.{raw_body}"`, garantizando integridad, autenticidad y protección contra ataques de repetición (*replay attacks*).

### 4. Especificación de API REST v1 (`crates/api`)

- **Sondas operativas (sin auth):** `GET /healthz`, `GET /readyz`.
- **Contexto multi-organización:** cabecera `X-Organization-Id: <uuid>`.
- **Autenticación dual:**
  - Sesiones de usuario: `Authorization: Bearer <jwt>` con **Access Token + Refresh Token** rotativo (`refresh_tokens`).
  - Acceso programático: `X-API-Key: <key>` con *scopes* granulares (`recurso:accion`).

| Módulo | Endpoint | Rol mínimo (JWT) | Scope (API Key) |
| :--- | :--- | :--- | :--- |
| **Auth** | `POST /api/v1/auth/register` | Público | — |
| **Auth** | `POST /api/v1/auth/login` | Público | — |
| **Auth** | `POST /api/v1/auth/refresh` | Público (refresh token) | — |
| **Auth** | `POST /api/v1/auth/logout` | Usuario autenticado | — |
| **Auth** | `GET /api/v1/auth/me` | Usuario autenticado | — |
| **Orgs** | `POST /api/v1/orgs`, `GET /api/v1/orgs` | Autenticado / Miembro | — |
| **Miembros** | `GET/POST/PATCH/DELETE /api/v1/orgs/members...` | `viewer` (GET) / `owner` (gestión) | `org:admin` |
| **API Keys** | `GET/POST/DELETE /api/v1/api-keys...` | `owner` | `org:admin` |
| **Monitores** | `GET /api/v1/monitors`, `GET /api/v1/monitors/{id}` | `viewer` | `monitors:read` |
| **Monitores** | `POST/PATCH/DELETE /api/v1/monitors...`, `pause`, `resume` | `worker` | `monitors:write` |
| **Chequeos** | `GET /api/v1/monitors/{id}/checks` | `viewer` | `checks:read` |
| **Incidentes** | `GET /api/v1/monitors/{id}/incidents` | `viewer` | `incidents:read` |
| **Mantenimiento** | `GET /api/v1/maintenance-windows` | `viewer` | `maintenance:read` |
| **Mantenimiento** | `POST/PATCH/DELETE /api/v1/maintenance-windows...` | `worker` | `maintenance:write` |
| **Alertas** | `GET /api/v1/alert-channels` | `viewer` | `alerts:read` |
| **Alertas** | `POST/PATCH/DELETE /api/v1/alert-channels...`, `POST .../test` | `worker` | `alerts:write` |

## Consecuencias

- Los contratos en `crates/domain` definen una única fuente de verdad serializable para productores y consumidores SQS.
- La rotación de `refresh_tokens` con `family_id` permite detectar reutilización de tokens comprometidos.
- Excluir credenciales de `alert-events` minimiza el riesgo de exposición en colas de mensajería.
