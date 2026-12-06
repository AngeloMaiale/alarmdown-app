# ADR 0009: Pipeline Asíncrono, Leader Election en Redis, Histéresis e Idempotencia de Alertas

- **Estado:** Aceptado
- **Fecha:** 2026-12-06

## Contexto

El flujo central de monitoreo de Alarmdown requiere cuatro procesos asíncronos desacoplados (`scheduler`, `probe-worker`, `evaluator`, `alert-dispatcher`) comunicándose mediante Amazon SQS y coordinando estado en PostgreSQL y Redis sin duplicar chequeos ni alertas, manteniendo a `probe-worker` completamente *stateless* y protegido contra DNS rebinding / SSRF.

## Decisión

1. **`scheduler` (Leader Election en Redis):**
   - Usa un lease en Redis (`scheduler:leader`) con TTL de `15` segundos renovado cada `5` segundos mediante script Lua atómico que valida el token único de la instancia, y liberación segura al apagar.
   - El líder ejecuta un *tick* cada `1` segundo reclamando lotes de hasta `100` monitores vencidos con `FOR UPDATE SKIP LOCKED`, avanzando `next_check_at` y publicando un mensaje en `check-jobs` por cada región configurada.
2. **`probe-worker` (*Stateless* + Defensa SSRF en DNS + Long Polling):**
   - No posee dependencias ni credenciales de PostgreSQL ni de Redis.
   - Hace *long polling* en `check-jobs` (`WaitTimeSeconds = 20`).
   - Antes de conectar por HTTP/HTTPS, resuelve el DNS y valida todas las IPs resueltas contra `domain::ssrf` (bloqueando privadas/loopback/IMDS `169.254.169.254` salvo `ALLOW_PRIVATE_MONITOR_TARGETS=true`), fijando la IP validada en el cliente HTTP para prevenir *DNS rebinding*.
   - Publica `CheckResultPayload` en `check-results` y solo borra el mensaje de `check-jobs` tras confirmar publicación.
3. **`evaluator` (Máquina de estados, Mantenimiento y Confirmación con `DelaySeconds = 5`):**
   - Persiste cada resultado en `check_results` (tabla particionada), evalúa ventanas de mantenimiento activas de la organización (puntuales y cron de 5 campos con zona horaria IANA) y rastrea regiones fallidas en Redis (`failed_regions:{monitor_id}`).
   - Ejecuta la máquina de estados pura (`domain::state_machine::evaluate_transition`):
     - Si entra o permanece en `UNCONFIRMED`, re-encola un trabajo de confirmación directo en `check-jobs` con `DelaySeconds = 5` (`is_confirmation = true`).
     - Al confirmar `DOWN`, abre el incidente respetando el índice único de incidente abierto por monitor.
     - En recuperación desde `DOWN`, exige `consecutive_successes >= recovery_threshold` (default `2`) antes de pasar a `UP`/`DEGRADED` y resolver el incidente.
     - Durante `MAINTENANCE`, registra resultados y transiciona estado a `MAINTENANCE`, pero suprime toda emisión en `alert-events`.
4. **`alert-dispatcher` (Cooldown e Idempotencia por Canal):**
   - Consulta el cooldown `cooldown:{monitor_id}:{tipo_alerta}` en Redis (TTL `300` segundos) almacenando el `event_id` del mensaje actual: si un mensaje distinto llega dentro de la ventana de 300s se descarta silenciosamente; si es un reintento SQS del mismo `event_id`, se permite reintentar los canales pendientes.
   - Mantiene idempotencia por canal (`alert_sent:{event_id}:{channel_id}`, TTL `3600`s) para evitar duplicados cuando un canal falla y otro tuvo éxito dentro del mismo evento.
   - Despacha a Telegram, Email (AWS SESv2) y Webhooks con firma HMAC-SHA256 (`X-Alarmdown-Delivery-Id`, `X-Alarmdown-Timestamp`, `X-Alarmdown-Signature`).

## Consecuencias

- La lógica pura de SSRF y máquina de estados en `crates/domain` es 100% testeable sin infraestructura externa.
- El re-chequeo de confirmación (`DelaySeconds = 5`) ocurre sin sobrecargar el polling del `scheduler`.
- Los reintentos de SQS y fallos parciales de canales no provocan duplicación de notificaciones ya entregadas.
