use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// Estado vigente de un monitor en su máquina de estados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MonitorStatus {
    Pending,
    Up,
    Degraded,
    Unconfirmed,
    Down,
    Paused,
    Maintenance,
}

impl MonitorStatus {
    /// Representación textual persistida en PostgreSQL (`monitor_status`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Up => "UP",
            Self::Degraded => "DEGRADED",
            Self::Unconfirmed => "UNCONFIRMED",
            Self::Down => "DOWN",
            Self::Paused => "PAUSED",
            Self::Maintenance => "MAINTENANCE",
        }
    }
}

impl fmt::Display for MonitorStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MonitorStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PENDING" => Ok(Self::Pending),
            "UP" => Ok(Self::Up),
            "DEGRADED" => Ok(Self::Degraded),
            "UNCONFIRMED" => Ok(Self::Unconfirmed),
            "DOWN" => Ok(Self::Down),
            "PAUSED" => Ok(Self::Paused),
            "MAINTENANCE" => Ok(Self::Maintenance),
            other => Err(format!("invalid monitor status: {other}")),
        }
    }
}

/// Resultado puntual de una ejecución de chequeo realizada por `probe-worker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckStatus {
    Up,
    Degraded,
    Down,
}

impl CheckStatus {
    /// Representación textual persistida en PostgreSQL (`check_status`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Up => "UP",
            Self::Degraded => "DEGRADED",
            Self::Down => "DOWN",
        }
    }
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CheckStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "UP" => Ok(Self::Up),
            "DEGRADED" => Ok(Self::Degraded),
            "DOWN" => Ok(Self::Down),
            other => Err(format!("invalid check status: {other}")),
        }
    }
}

/// Tipos de alerta emitidos por `evaluator` hacia `alert-dispatcher`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertType {
    Up,
    Degraded,
    Down,
}

/// Canales de notificación soportados por organización.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertChannelType {
    Telegram,
    Email,
    Webhook,
}

impl AlertChannelType {
    /// Representación textual persistida en PostgreSQL (`alert_channel_type`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Telegram => "telegram",
            Self::Email => "email",
            Self::Webhook => "webhook",
        }
    }
}

impl fmt::Display for AlertChannelType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AlertChannelType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "telegram" => Ok(Self::Telegram),
            "email" => Ok(Self::Email),
            "webhook" => Ok(Self::Webhook),
            other => Err(format!("invalid alert channel type: {other}")),
        }
    }
}

/// Métodos HTTP permitidos para la configuración de chequeos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
    Options,
}

impl HttpMethod {
    /// Representación textual persistida en PostgreSQL (`http_method`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Options => "OPTIONS",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HttpMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "GET" => Ok(Self::Get),
            "HEAD" => Ok(Self::Head),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "OPTIONS" => Ok(Self::Options),
            other => Err(format!("invalid http method: {other}")),
        }
    }
}

/// Roles RBAC soportados dentro de una organización.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Owner,
    Worker,
    Viewer,
}

impl Role {
    /// Representación textual persistida en PostgreSQL (`organization_role`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Worker => "worker",
            Self::Viewer => "viewer",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Viewer => 1,
            Self::Worker => 2,
            Self::Owner => 3,
        }
    }

    /// Devuelve `true` si el rol actual satisface el rol mínimo requerido (`Owner >= Worker >= Viewer`).
    pub fn satisfies(self, required: Self) -> bool {
        self.rank() >= required.rank()
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "owner" => Ok(Self::Owner),
            "worker" => Ok(Self::Worker),
            "viewer" => Ok(Self::Viewer),
            other => Err(format!("invalid role: {other}")),
        }
    }
}

/// Scopes granulares soportados por las API Keys de organización.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ApiScope {
    #[serde(rename = "monitors:read")]
    MonitorsRead,
    #[serde(rename = "monitors:write")]
    MonitorsWrite,
    #[serde(rename = "checks:read")]
    ChecksRead,
    #[serde(rename = "incidents:read")]
    IncidentsRead,
    #[serde(rename = "maintenance:read")]
    MaintenanceRead,
    #[serde(rename = "maintenance:write")]
    MaintenanceWrite,
    #[serde(rename = "alerts:read")]
    AlertsRead,
    #[serde(rename = "alerts:write")]
    AlertsWrite,
    #[serde(rename = "org:admin")]
    OrgAdmin,
}

impl ApiScope {
    /// Representación textual en formato `recurso:accion`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MonitorsRead => "monitors:read",
            Self::MonitorsWrite => "monitors:write",
            Self::ChecksRead => "checks:read",
            Self::IncidentsRead => "incidents:read",
            Self::MaintenanceRead => "maintenance:read",
            Self::MaintenanceWrite => "maintenance:write",
            Self::AlertsRead => "alerts:read",
            Self::AlertsWrite => "alerts:write",
            Self::OrgAdmin => "org:admin",
        }
    }
}

impl fmt::Display for ApiScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApiScope {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "monitors:read" => Ok(Self::MonitorsRead),
            "monitors:write" => Ok(Self::MonitorsWrite),
            "checks:read" => Ok(Self::ChecksRead),
            "incidents:read" => Ok(Self::IncidentsRead),
            "maintenance:read" => Ok(Self::MaintenanceRead),
            "maintenance:write" => Ok(Self::MaintenanceWrite),
            "alerts:read" => Ok(Self::AlertsRead),
            "alerts:write" => Ok(Self::AlertsWrite),
            "org:admin" => Ok(Self::OrgAdmin),
            other => Err(format!("invalid api scope: {other}")),
        }
    }
}
