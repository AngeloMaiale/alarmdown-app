# GEMINI.md — Reglas de `alarmdown-app`

## 1. Regla Obligatoria del Grafo de Conocimiento (`graphify`)
- **Antes de aplicar cualquier cambio sustancial** (arquitectura, nuevos módulos o servicios, migraciones SQL, contratos SQS, endpoints o CI):
  1. Consultar `graphify-out/graph.json` (`graphify query "<consulta>"` y/o `graphify-out/GRAPH_REPORT.md`).
  2. Verificar si `graphify-out/` está desactualizado respecto a los archivos modificados o añadidos; si lo está, actualizarlo (`--update`) antes de diseñar o editar.
- **Después de aplicar cualquier cambio sustancial:**
  - Ejecutar la actualización incremental de `graphify` (`--update`) para dejar el grafo sincronizado.

## 2. Gobernanza e Invariantes del Workspace Rust
- Seguir los ADRs de [`docs/adr/`](./docs/adr/). Las decisiones críticas y flujos nuevos se consultan con el usuario antes de implementarlos.
- `crates/domain` debe permanecer libre de `sqlx` y `aws-sdk-*`.
- `crates/probe-worker` debe permanecer libre de `sqlx` y `redis`.
- Toda consulta `sqlx` debe seguir usando `sqlx::query` / `sqlx::query_scalar` en runtime (sin macros `query!()` que exijan base de datos en tiempo de compilación) mientras no se configure modo offline `.sqlx/`.
- Cero advertencias en `cargo fmt --all -- --check` y `cargo clippy --workspace --all-targets -- -D warnings`.
