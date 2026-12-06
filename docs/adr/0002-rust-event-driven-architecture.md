# ADR 0002: Arquitectura en Rust Orientada a Eventos y Desacoplamiento de Workers

- **Estado:** Aceptado
- **Fecha:** 2026-12-05

## Contexto

El sistema debe ejecutar chequeos HTTP de manera periódica y escalable, tolerar fallos de réplicas sin duplicar ejecuciones y minimizar la superficie de exposición de credenciales sensibles (especialmente credenciales de base de datos) en los workers de red.

## Decisión

1. Implementar los servicios en **Rust** dentro de un **Cargo Workspace** (`api`, `scheduler`, `probe-worker`, `evaluator`, `alert-dispatcher` + crate compartido `domain`).
2. Orquestar la ejecución mediante un **planificador central (`scheduler`)** conectado a **Redis** para *Leader Election* (lock distribuido), evitando duplicidad de disparos entre réplicas.
3. Desacoplar la comunicación interna usando tres colas en **Amazon SQS** (con sus respectivas *Dead-Letter Queues*):
   - `check-jobs`: trabajos de chequeo publicados por `scheduler` (y re-chequeos de confirmación publicados por `evaluator`).
   - `check-results`: resultados puntuales emitidos por `probe-worker`.
   - `alert-events`: eventos de notificación emitidos por `evaluator` para `alert-dispatcher`.
4. Mantener a `probe-worker` **100% stateless y sin acceso ni credenciales de PostgreSQL**: solo consume `check-jobs`, realiza la petición HTTP/TLS y publica el resultado en `check-results`.
5. Separar un consumidor dedicado (`evaluator`) para persistir `check_results`, actualizar `monitors`, gestionar `incidents` y decidir cuándo encolar confirmaciones o alertas.

## Consecuencias

- **Menor privilegio (*least privilege*):** los workers expuestos a URLs arbitrarias de terceros no poseen credenciales de la base de datos principal.
- **Escalabilidad independiente:** `probe-worker` puede escalar horizontalmente o desplegarse en múltiples regiones sin saturar conexiones de PostgreSQL.
- Mayor número de componentes y contratos de mensajería que deben versionarse en `crates/domain`.
