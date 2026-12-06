# ADR 0008: Defensa SSRF, Cifrado AES-256-GCM de Secretos de Canales y API de Negocio

- **Estado:** Aceptado
- **Fecha:** 2026-12-06

## Contexto

Los endpoints de negocio (`monitors`, `checks`, `incidents`, `maintenance-windows`, `alert-channels`) reciben URLs arbitrarias de clientes y secretos de notificación (tokens de Telegram y secretos HMAC de webhooks), además de consultar el historial particionado `check_results`.

## Decisión

1. **Protección SSRF en URLs de monitores y webhooks:**
   - Se exige esquema `http` o `https` sin credenciales embebidas (`user:pass@host`).
   - Por defecto se bloquean direcciones privadas RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), loopback (`127/8`, `::1`), CGNAT (`100.64/10`), link-local / AWS IMDS (`169.254.169.254`), direcciones IPv6 *unique-local* (`fc00::/7`) / *link-local* (`fe80::/10`), IPv4 mapeadas en IPv6 y hostnames internos (`.local`, `.internal`, `localhost`).
   - El flag de entorno `ALLOW_PRIVATE_MONITOR_TARGETS` (default `false`) permite habilitar destinos locales únicamente en entornos de prueba controlada.
2. **Cifrado de secretos en `alert_channels.config`:**
   - Los secretos (`bot_token` en Telegram y `signing_secret` en Webhooks) se cifran en aplicación con **AES-256-GCM** usando la clave `CHANNEL_ENCRYPTION_KEY` (32 bytes) y prefijo `enc:v1:<base64url(nonce || ciphertext)>` antes de persistir en PostgreSQL.
   - Las respuestas de lectura (`GET`/`POST`/`PATCH`) devuelven dichos campos enmascarados como `"***"`. En actualizaciones parciales (`PATCH`), omitir el campo secreto o enviar `"***"` conserva el valor cifrado existente.
   - El formato `enc:v1:` deja preparado el reemplazo o *envelope encryption* con AWS KMS en Fase 1+.
3. **Límites de paginación por cursor compuesto:**
   - `/api/v1/monitors/{id}/checks` usa cursor `(checked_at, id)` con `limit` por defecto `50` y máximo `200`.
4. **Prueba de canales (`POST /api/v1/alert-channels/{id}/test`):**
   - Valida que el canal exista en la organización y esté habilitado, y emite un `EventEnvelope<AlertEventPayload>` a través del puerto `AlertEventPublisher` (respondiendo `202 Accepted`), listo para conectarse a SQS `alert-events`.

## Consecuencias

- Se mitigan ataques SSRF contra la VPC o la metadata de instancias EC2/ECS/EKS desde el registro en API (complementado luego por validación DNS en `probe-worker`).
- Los secretos de notificación no quedan en texto plano ni en PostgreSQL ni en las respuestas HTTP.
- El desacople vía `AlertEventPublisher` mantiene `crates/api` testeable offline sin depender de LocalStack/SQS durante pruebas unitarias.
