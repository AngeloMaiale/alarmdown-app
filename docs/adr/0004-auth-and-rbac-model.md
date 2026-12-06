# ADR 0004: Modelo de Autenticación Dual y Control de Acceso (RBAC)

- **Estado:** Aceptado
- **Fecha:** 2026-12-05

## Contexto

La API de Alarmdown debe atender tanto a usuarios interactuando desde sesiones web/CLI como a integraciones automatizadas o pipelines de CI/CD pertenecientes a distintas organizaciones.

## Decisión

1. **Autenticación dual:**
   - **JWT:** para sesiones de usuario autenticado y verificación de sus permisos dentro de la organización.
   - **API Keys por organización:** para acceso programático automatizado.
2. **Modelo RBAC por organización con tres roles:**
   - `owner`: control total de la organización (gestión de miembros, roles, API Keys, monitores, ventanas de mantenimiento y canales de alerta).
   - `worker`: gestión operativa de monitores (crear, editar, pausar), ventanas de mantenimiento y canales de alerta; sin acceso a gestión de miembros ni API Keys.
   - `viewer`: acceso de solo lectura sobre monitores, historial de `check_results` e `incidents`.

## Consecuencias

- Permite separar el acceso humano interactivo del acceso máquina-a-máquina desde Fase 0.
- Todos los endpoints de `crates/api` deben validar pertenencia a la organización y rol mínimo requerido antes de ejecutar operaciones.
