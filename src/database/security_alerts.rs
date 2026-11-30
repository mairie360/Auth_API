//! Delivery of the session alerts queued in `session_security_alerts` (a refresh token used again
//! queues one here; the business API queues the ones its front proxies report).

use mairie360_api_lib::database::db_interface::{ApiRequestDto, QueryParam};
use serde::{Deserialize, Serialize};

/// An alert claimed for delivery, with the agent it is sent to.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClaimedAlert {
    pub id: i64,
    pub user_id: i64,
    pub level: String,
    pub ip_address: Option<String>,
    pub device_info: Option<String>,
    pub created_at: String,
    pub email: String,
    pub first_name: String,
    pub last_name: String,
}

/// Claims up to 20 unsent alerts (5 attempts at most, one per minute) for this replica: the rows are
/// locked with `SKIP LOCKED` and their attempt counted in the same statement, so two replicas never
/// send the same alert at once.
#[derive(serde::Deserialize)]
pub struct ClaimUnsentAlertsQueryView {
    params: Vec<QueryParam>,
}

impl ClaimUnsentAlertsQueryView {
    #[must_use]
    pub const fn new() -> Self {
        Self { params: Vec::new() }
    }
}

impl Default for ClaimUnsentAlertsQueryView {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiRequestDto for ClaimUnsentAlertsQueryView {
    fn query_sql(&self) -> &'static str {
        "WITH claimed AS (\
            UPDATE session_security_alerts SET attempts = attempts + 1, last_attempt_at = now() \
            WHERE id IN (\
                SELECT id FROM session_security_alerts \
                WHERE sent_at IS NULL AND attempts < 5 \
                  AND (last_attempt_at IS NULL OR last_attempt_at < now() - interval '1 minute') \
                ORDER BY id LIMIT 20 FOR UPDATE SKIP LOCKED\
            ) RETURNING *\
        ) SELECT row_to_json(t) FROM (\
            SELECT c.id, c.user_id, c.level, host(c.ip_address) AS ip_address, c.device_info, \
                   c.created_at, u.email, u.first_name, u.last_name \
            FROM claimed c JOIN users u ON u.id = c.user_id\
        ) t"
    }

    fn query_params(&self) -> &[QueryParam] {
        &self.params
    }
}

/// Records the delivery of an alert: sent, or the reason it failed (never a value, 200 characters).
#[derive(serde::Deserialize)]
pub struct RecordAlertDeliveryQueryView {
    params: Vec<QueryParam>,
}

impl RecordAlertDeliveryQueryView {
    #[must_use]
    pub fn sent(alert_id: i64) -> Self {
        Self {
            params: vec![QueryParam::I64(alert_id), QueryParam::Text(String::new())],
        }
    }

    #[must_use]
    pub fn failed(alert_id: i64, reason: &str) -> Self {
        Self {
            params: vec![
                QueryParam::I64(alert_id),
                QueryParam::Text(reason.chars().take(200).collect()),
            ],
        }
    }
}

impl ApiRequestDto for RecordAlertDeliveryQueryView {
    fn query_sql(&self) -> &'static str {
        "UPDATE session_security_alerts SET \
            sent_at = CASE WHEN $2 = '' THEN now() ELSE sent_at END, \
            last_error = NULLIF($2, '') \
         WHERE id = $1"
    }

    fn query_params(&self) -> &[QueryParam] {
        &self.params
    }
}

/// E-mail address of an active administrator (one JSON string per row).
#[derive(serde::Deserialize)]
pub struct ActiveAdminEmailsQueryView {
    params: Vec<QueryParam>,
}

impl ActiveAdminEmailsQueryView {
    #[must_use]
    pub const fn new() -> Self {
        Self { params: Vec::new() }
    }
}

impl Default for ActiveAdminEmailsQueryView {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiRequestDto for ActiveAdminEmailsQueryView {
    fn query_sql(&self) -> &'static str {
        "SELECT to_json(u.email) FROM users u \
         JOIN user_roles ur ON ur.user_id = u.id JOIN roles r ON r.id = ur.role_id \
         WHERE r.name = 'Admin' AND NOT COALESCE(u.is_archived, false) \
           AND u.status IS DISTINCT FROM 'suspended' \
         ORDER BY u.id"
    }

    fn query_params(&self) -> &[QueryParam] {
        &self.params
    }
}
