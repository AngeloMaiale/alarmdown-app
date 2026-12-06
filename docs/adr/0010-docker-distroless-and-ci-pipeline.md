# ADR 0010: Empaquetado Docker Multi-Stage Distroless y Pipeline de CI/Seguridad

- **Estado:** Aceptado
- **Fecha:** 2026-12-06

## Contexto

Los cinco servicios de `alarmdown-app` (`api`, `scheduler`, `probe-worker`, `evaluator`, `alert-dispatcher`) deben empaquetarse como imágenes Docker mínimas, reproducibles y seguras para ejecutarse primero en Amazon ECS Fargate y posteriormente en Amazon EKS, con caché eficiente de dependencias Rust y verificaciones automatizadas en GitHub Actions.

## Decisión

1. **Dockerfile único parametrizado (`ARG BIN_NAME`):**
   - Usa **4 etapas** basadas en **`cargo-chef`** (`lukemathwalker/cargo-chef:latest-rust-1-bookworm`) + **`gcr.io/distroless/cc-debian12:nonroot`**:
     1. `chef`: instala `cmake` y `build-essential` necesarios para compilar dependencias nativas (`aws-lc-sys`).
     2. `planner`: genera `recipe.json` con el grafo de dependencias del workspace.
     3. `builder`: ejecuta `cargo chef cook --release` para cachear dependencias entre builds y compila únicamente `--bin "${BIN_NAME}"` con `--locked`.
     4. `runtime`: imagen final *distroless* sin shell ni gestor de paquetes, corriendo como usuario `nonroot:nonroot` e incluyendo `/app/migrations`.
2. **Pipeline de CI en GitHub Actions (`.github/workflows/ci.yml`):**
   - `rust-quality`: valida `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` y `cargo test --workspace`.
   - `security-scans`: ejecuta **Gitleaks** (detección de secretos) y **`cargo-audit`** (`rustsec/audit-check`) sobre `Cargo.lock`.
   - `docker-build-and-trivy`: construye en matriz las 5 imágenes Docker (usando caché GHA) y las escanea con **Trivy** fallando ante vulnerabilidades `CRITICAL`/`HIGH` con fix disponible.
3. **Actualizaciones continuas (`.github/dependabot.yml`):**
   - Configura revisiones semanales para `cargo`, `docker` y `github-actions`.

## Consecuencias

- Las imágenes finales reducen drásticamente la superficie de ataque y el tamaño en ECR.
- El caché de `cargo-chef` + `Swatinem/rust-cache` mantiene los tiempos de CI acotados pese a compilar SDKs de AWS y `sqlx`.
- Ningún cambio con errores de formato, *clippy*, secretos filtrados o CVEs críticos/altos corregibles pasa a despliegue.
