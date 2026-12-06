# ADR 0007: Tokens EdDSA + Refresh Opaco, Errores RFC 9457 y Paginación por Cursor Compuesto

- **Estado:** Aceptado
- **Fecha:** 2026-12-06

## Contexto

La capa de autenticación y API REST de Alarmdown requiere tokens asimétricos verificables sin compartir secretos simétricos, revocación segura ante robo de sesiones, un flujo de registro limpio separado de la creación de organizaciones, respuestas de error consistentes y paginación eficiente sobre la tabla particionada `check_results`.

## Decisión

1. **Esquema de Tokens (`EdDSA` + Refresh Opaco):**
   - **Access Tokens:** JWT firmados con **EdDSA (Ed25519)** y TTL corto por defecto (`900` segundos / 15 min). Permiten verificación con clave pública incluso en futuros servicios o gateways sin exponer la clave privada de firma.
   - **Refresh Tokens:** tokens opacos generados con CSPRNG (32 bytes en base64url), almacenados exclusivamente como hash SHA-256 en `refresh_tokens` con TTL por defecto (`604800` segundos / 7 días).
   - **Detección de reutilización:** cada login inicia una familia (`family_id`). Si un Refresh Token ya rotado (`revoked_at IS NOT NULL`) vuelve a presentarse, el servidor revoca automáticamente todos los tokens activos de esa `family_id` y rechaza la solicitud (`TOKEN_REUSE_DETECTED`).
2. **Registro de Usuario (`POST /api/v1/auth/register`):**
   - Crea únicamente el registro en `users` (con hash Argon2id). La creación o incorporación a organizaciones ocurre explícitamente después vía `/api/v1/orgs` o invitaciones de un `owner`.
3. **Formato de Error Estandarizado (RFC 9457):**
   - Todos los errores HTTP devuelven `Content-Type: application/problem+json` siguiendo RFC 9457 (`type`, `title`, `status`, `detail`, `code`, opcionalmente `instance`).
4. **Paginación por Cursor Compuesto `(checked_at, id)`:**
   - Las consultas paginadas sobre `check_results` usan un cursor opaco (JSON codificado en base64url) con el par `(checked_at, id)` de la última fila retornada, aprovechando el índice `(monitor_id, checked_at DESC)` y la clave de particionamiento sin degradación por `OFFSET`.

## Consecuencias

- Las claves privadas Ed25519 quedan restringidas al servicio emisor (`api`), reduciendo superficie de ataque.
- El robo y reuso de un Refresh Token invalida de inmediato la cadena de sesión completa.
- Los clientes de la API consumen errores homogéneos compatibles con RFC 9457 y paginación estable incluso bajo inserciones continuas en `check_results`.
