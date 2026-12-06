use axum::{
    Router,
    routing::{delete, get, patch, post},
};
use http::HeaderName;
use tower_http::{
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};

use crate::{routes, state::AppState};

/// Cabecera estándar para trazabilidad por solicitud.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Construye el `Router` HTTP de `alarmdown-api` con middleware de trazabilidad.
pub fn build_router(state: AppState) -> Router {
    let request_id_header = HeaderName::from_static(REQUEST_ID_HEADER);

    let api_v1 = Router::new()
        .route("/auth/register", post(routes::auth::register))
        .route("/auth/login", post(routes::auth::login))
        .route("/auth/refresh", post(routes::auth::refresh))
        .route("/auth/logout", post(routes::auth::logout))
        .route("/auth/me", get(routes::auth::me))
        .route(
            "/orgs",
            post(routes::orgs::create_org).get(routes::orgs::list_orgs),
        )
        .route(
            "/orgs/members",
            get(routes::orgs::list_members).post(routes::orgs::add_member),
        )
        .route(
            "/orgs/members/{user_id}",
            patch(routes::orgs::update_member_role).delete(routes::orgs::remove_member),
        )
        .route(
            "/api-keys",
            post(routes::api_keys::create_api_key).get(routes::api_keys::list_api_keys),
        )
        .route("/api-keys/{id}", delete(routes::api_keys::revoke_api_key))
        .route(
            "/monitors",
            post(routes::monitors::create_monitor).get(routes::monitors::list_monitors),
        )
        .route(
            "/monitors/{id}",
            get(routes::monitors::get_monitor)
                .patch(routes::monitors::update_monitor)
                .delete(routes::monitors::delete_monitor),
        )
        .route(
            "/monitors/{id}/pause",
            post(routes::monitors::pause_monitor),
        )
        .route(
            "/monitors/{id}/resume",
            post(routes::monitors::resume_monitor),
        )
        .route(
            "/monitors/{id}/checks",
            get(routes::monitors::list_monitor_checks),
        )
        .route(
            "/monitors/{id}/incidents",
            get(routes::monitors::list_monitor_incidents),
        )
        .route(
            "/maintenance-windows",
            post(routes::maintenance::create_maintenance_window)
                .get(routes::maintenance::list_maintenance_windows),
        )
        .route(
            "/maintenance-windows/{id}",
            patch(routes::maintenance::update_maintenance_window)
                .delete(routes::maintenance::delete_maintenance_window),
        )
        .route(
            "/alert-channels",
            post(routes::alert_channels::create_alert_channel)
                .get(routes::alert_channels::list_alert_channels),
        )
        .route(
            "/alert-channels/{id}",
            patch(routes::alert_channels::update_alert_channel)
                .delete(routes::alert_channels::delete_alert_channel),
        )
        .route(
            "/alert-channels/{id}/test",
            post(routes::alert_channels::test_alert_channel),
        );

    Router::new()
        .route("/healthz", get(routes::health::healthz))
        .route("/readyz", get(routes::health::readyz))
        .nest("/api/v1", api_v1)
        .with_state(state)
        .layer(PropagateRequestIdLayer::new(request_id_header.clone()))
        .layer(TraceLayer::new_for_http())
        .layer(SetRequestIdLayer::new(request_id_header, MakeRequestUuid))
}
