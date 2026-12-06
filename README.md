# Alarmdown — Application (`alarmdown-app`)

Sistema distribuido de monitoreo de uptime y alertas construido en **Rust** con arquitectura orientada a eventos sobre AWS.

> Este repositorio forma parte de la arquitectura de 3 repositorios de Alarmdown:
> - `alarmdown-app`: servicios en Rust, migraciones SQL, entorno local y CI.
> - `alarmdown-infra`: infraestructura AWS con Terraform (VPC, ECR, RDS, Redis, SQS, SES, ECS Fargate → EKS).
> - `alarmdown-gitops`: charts Helm y manifiestos ArgoCD / Argo Rollouts / KEDA (Fase 4).

## Arquitectura de Servicios (Cargo Workspace)

- `crates/domain` — Tipos compartidos, estados del monitor, roles y contratos base.
- `crates/api` — API REST (autenticación dual con JWT + API Keys por organización y RBAC `owner`/`worker`/`viewer`).
- `crates/scheduler` — Planificador central con Leader Election en Redis; publica chequeos vencidos en `check-jobs`.
- `crates/probe-worker` — Worker *stateless* (sin acceso a PostgreSQL) que ejecuta chequeos HTTP/TLS y publica en `check-results`.
- `crates/evaluator` — Consumidor dedicado que persiste resultados, evalúa la máquina de estados e incidentes y publica en `alert-events`.
- `crates/alert-dispatcher` — Verifica *cooldown* en Redis (`cooldown:{monitor_id}:{tipo_alerta}`) y despacha notificaciones (Telegram, AWS SES y Webhooks HMAC).

## Entorno Local (Fase 0)

```bash
cp .env.example .env
docker compose up -d
cargo check --workspace
```

## Decisiones de Arquitectura (ADRs)

Consulta el registro de decisiones en [`docs/adr/`](./docs/adr/).
