# ADR 0003: Máquina de Estados del Monitor, Histéresis y Control de Alertas

- **Estado:** Aceptado
- **Fecha:** 2026-12-05

## Contexto

Un monitor de uptime no debe generar falsos positivos ante microcortes transitorios ni saturar los canales de notificación cuando un servicio permanece inestable o en ventana de mantenimiento programado.

## Decisión

### 1. Máquina de estados del monitor (`monitors.current_status`)
- `PENDING`: recién creado, aún sin primer chequeo completado.
- `UP`: responde con éxito dentro del umbral esperado.
- `DEGRADED`: responde exitosamente pero con latencia mayor a `2000 ms`.
- `UNCONFIRMED`: un chequeo falló (o falló en una región) estando previamente `UP` y requiere confirmación adicional antes de declararse `DOWN`.
- `DOWN`: caída confirmada (sin respuesta o código de error tras confirmación).
- `PAUSED`: detenido manualmente por el usuario (no se ejecutan chequeos).
- `MAINTENANCE`: ventana de mantenimiento programada; **continúa ejecutando y registrando chequeos**, pero **silencia el envío de alertas**.

### 2. Histéresis de recuperación
- Se mantiene un contador `consecutive_successes` (entero, default `0`).
- Cuando un monitor está `DOWN` y un chequeo resulta exitoso, `consecutive_successes` se incrementa en `1`.
- Solo cuando `consecutive_successes >= 2` el monitor transiciona oficialmente a `UP`, resuelve el incidente activo y dispara la alerta de recuperación.

### 3. Reglas de alertas, canales y cooldown
- Se emiten alertas en transiciones a `UP`, `DOWN` y `DEGRADED` (excepto en `MAINTENANCE`).
- Canales soportados en v1: **Telegram** (canal general), **Email vía AWS SES** y **Webhooks genéricos firmados con HMAC**.
- **Control de cooldown en Redis:** antes de despachar una notificación, `alert-dispatcher` consulta la clave única `cooldown:{monitor_id}:{tipo_alerta}` con TTL de `300` segundos (5 minutos). Si existe, descarta el envío silenciosamente; si no existe, la crea y despacha la alerta.

### 4. Modelo de datos principal
- `monitors`: estado vigente (`current_status`), `last_checked_at`, `next_check_at`, `last_status_change_at`, `consecutive_successes`.
- `check_results`: `id`, `monitor_id`, `region`, `checked_at`, `status` (`UP`/`DOWN`/`DEGRADED`), `status_code`, `response_time_ms`, `error_message`.
- `incidents`: `monitor_id`, `started_at`, `resolved_at`, `cause`.

## Consecuencias

- Reduce falsos positivos en caídas y recuperaciones intermitentes (*flapping*).
- Conserva visibilidad histórica durante `MAINTENANCE` sin despertar al equipo de guardia.
- El cooldown por `(monitor_id, tipo_alerta)` acota el ruido sin bloquear alertas de distinta naturaleza.
