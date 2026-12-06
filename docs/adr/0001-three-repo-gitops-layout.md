# ADR 0001: Separación en 3 Repositorios (App, Infra, GitOps) y Ruta Progresiva en AWS

- **Estado:** Aceptado
- **Fecha:** 2026-12-05

## Contexto

Alarmdown busca combinar el aprendizaje práctico de **Rust** con prácticas avanzadas de infraestructura como código y despliegue en **AWS**, manteniendo un límite claro entre el ciclo de vida del código de aplicación, el aprovisionamiento de nube y el despliegue declarativo en Kubernetes.

## Decisión

1. Estructurar el proyecto en **tres repositorios Git independientes** bajo `Alarmdown/`:
   - `alarmdown-app`: código fuente en Rust (Cargo Workspace), migraciones SQL, Docker Compose local y pipelines de CI.
   - `alarmdown-infra`: módulos de **Terraform** para aprovisionar la infraestructura AWS y gestionar entornos efímeros (`dev`, `prod`).
   - `alarmdown-gitops`: charts de Helm, aplicaciones de ArgoCD, estrategias de Argo Rollouts y escalado KEDA para la fase de Kubernetes.
2. Seguir una **evolución progresiva de cómputo en AWS**: iniciar con **Amazon ECS Fargate** sobre módulos reutilizables de Terraform (VPC, ECR, RDS, Redis, SQS, SES) antes de evolucionar a **Amazon EKS + GitOps (ArgoCD)**.

## Consecuencias

- Permite evolucionar permisos IAM, pipelines de CI/CD y despliegues sin acoplar commits de aplicación con cambios de infraestructura.
- Facilita el modelo GitOps puro al llegar a EKS, donde ArgoCD observa exclusivamente `alarmdown-gitops`.
- Requiere coordinar versiones de imágenes Docker/ECR entre `alarmdown-app` y los repositorios de despliegue.
