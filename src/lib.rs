//! API keys for any model of a Laravel for Rust app: hashed keys in an `api_keys` table, shown in
//! plain text only once, and middleware that authenticates a request by its key and records when
//! the key was last used.
//!
//! A take on givebutter/laravel-keyable. The owner of a key is a [`Subject`]: its table (also the
//! morph type stored in `keyable_type`) and its id.

use std::fmt::Display;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::db::{Condition, col};
use laravel::foundation::ServiceProvider;
use laravel::http::{Json, Middleware, Next, Request, Response};
use laravel::model::{Model, create, model};
use laravel::time::Timestamp;
use serde_json::json;
use sha2::{Digest, Sha256};

/// The model that owns a key: its table (`users`) and its id.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Subject {
    pub table: String,
    pub id: String,
}

impl Subject {
    /// `Subject::new("users", 1)`: any id that displays (integer, UUID, ULID).
    pub fn new(table: impl Into<String>, id: impl Display) -> Self {
        Self {
            table: table.into(),
            id: id.to_string(),
        }
    }

    /// The subject of a model's key, its table taken from the model.
    pub fn of<M: Model>(id: impl Display) -> Self {
        Self::new(M::META.table, id)
    }

    fn key(&self) -> Condition {
        // ponytail: integer ids bind as integers so Postgres compares bigint to bigint.
        match self.id.parse::<i64>() {
            Ok(id) => col("id").eq(id),
            Err(_) => col("id").eq(self.id.clone()),
        }
    }
}

/// One key. `key` holds the SHA-256 hash of the secret, never the secret itself.
#[model(table = "api_keys")]
pub struct ApiKey {
    pub id: i64,
    pub keyable_type: Option<String>,
    pub keyable_id: Option<String>,
    pub name: Option<String>,
    #[serde(skip)]
    pub key: String,
    pub last_used_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub deleted_at: Option<Timestamp>,
}

impl ApiKey {
    /// The owner of the key, `None` for a key of no model.
    #[must_use]
    pub fn keyable(&self) -> Option<Subject> {
        Some(Subject::new(
            self.keyable_type.clone()?,
            self.keyable_id.as_deref()?,
        ))
    }
}

/// Where the middleware reads the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// The `header` header (default `X-Authorization`).
    #[default]
    Header,
    /// `Authorization: Bearer <key>`.
    Bearer,
}

/// The keyable configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyableConfig {
    /// `KEYABLE_MODE`: `header` (default) or `bearer`.
    pub mode: Mode,
    /// `KEYABLE_KEY`, default `X-Authorization`.
    pub header: String,
    /// `KEYABLE_ALLOW_EMPTY_MODELS`: accept keys that belong to no model.
    pub allow_empty_models: bool,
}

impl Default for KeyableConfig {
    fn default() -> Self {
        Self {
            mode: Mode::Header,
            header: "X-Authorization".to_owned(),
            allow_empty_models: false,
        }
    }
}

fn hash(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn live() -> Condition {
    ApiKey::deleted_at.is_null()
}

/// Makes a key named `name` for `owner` (`None` = a key of no model) and returns it with the
/// plain-text key, `<id>|<secret>`. Only its hash is stored: show the plain key once.
///
/// # Errors
///
/// Fails when the database fails.
pub async fn create(
    owner: Option<&Subject>,
    name: Option<&str>,
) -> laravel::Result<(ApiKey, String)> {
    let secret = laravel::str::random(40);
    let key = create!(ApiKey {
        keyable_type: owner.map(|o| o.table.clone()),
        keyable_id: owner.map(|o| o.id.clone()),
        name: name.map(str::to_owned),
        key: hash(&secret),
    })
    .await?;
    let plain = format!("{}|{secret}", key.id);
    Ok((key, plain))
}

/// The live key matching a plain-text key; `Ok(None)` when it's malformed, unknown, revoked or
/// wrong.
///
/// # Errors
///
/// Fails when the database fails.
pub async fn find(plain: &str) -> laravel::Result<Option<ApiKey>> {
    let Some((id, secret)) = plain.split_once('|') else {
        return Ok(None);
    };
    let Ok(id) = id.parse::<i64>() else {
        return Ok(None);
    };
    if secret.is_empty() {
        return Ok(None);
    }
    let found = ApiKey::query()
        .filter(live() & ApiKey::id.eq(id))
        .first()
        .await?;
    Ok(found.filter(|k| constant_time_eq(k.key.as_bytes(), hash(secret).as_bytes())))
}

/// The live keys of a model, newest first.
///
/// # Errors
///
/// Fails when the query fails.
pub async fn keys_of(owner: &Subject) -> laravel::Result<Vec<ApiKey>> {
    ApiKey::query()
        .filter(
            live()
                & ApiKey::keyable_type.eq(Some(owner.table.clone()))
                & ApiKey::keyable_id.eq(Some(owner.id.clone())),
        )
        .order_by(ApiKey::id.desc())
        .get()
        .await
}

/// Soft-deletes a key: it stops authenticating at once.
///
/// # Errors
///
/// Fails when the database fails.
pub async fn revoke(id: i64) -> laravel::Result<()> {
    ApiKey::query()
        .filter(live() & ApiKey::id.eq(id))
        .update()
        .deleted_at(Some(Timestamp::now()))
        .await?;
    Ok(())
}

fn unauthorized() -> Response {
    Response::new(Json(json!({ "errors": [{ "message": "Unauthorized" }] }))).with_status(401)
}

/// Lets through requests carrying a valid key (header or bearer, per [`KeyableConfig`]), updates
/// its `last_used_at` and adds it to the request extensions: `request.extension::<ApiKey>()`.
/// Others get `401` JSON.
#[derive(Debug, Clone, Copy, Default)]
pub struct Authenticate;

impl Middleware for Authenticate {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = laravel::config::config().section::<KeyableConfig>().clone();
        let plain = match config.mode {
            Mode::Header => request.header(config.header.as_str()),
            Mode::Bearer => request
                .header("authorization")
                .and_then(|v| v.strip_prefix("Bearer ")),
        }
        .unwrap_or_default()
        .trim()
        .to_owned();
        let Some(mut key) = find(&plain).await? else {
            return Ok(unauthorized());
        };
        match key.keyable() {
            Some(owner) => {
                let exists = laravel::db::table(owner.table.as_str())
                    .filter(owner.key())
                    .exists()
                    .await?;
                if !exists {
                    return Ok(unauthorized());
                }
            }
            None if !config.allow_empty_models => return Ok(unauthorized()),
            None => {}
        }
        let now = Timestamp::now();
        ApiKey::query()
            .filter(ApiKey::id.eq(key.id))
            .update()
            .last_used_at(Some(now))
            .await?;
        key.last_used_at = Some(now);
        let mut http = request.into_http();
        http.extensions_mut().insert(key);
        Ok(next.run(Request::from_http(http)).await)
    }
}

/// Registers the `api_keys` migration and [`KeyableConfig`].
pub struct KeyableServiceProvider;

impl ServiceProvider for KeyableServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let defaults = KeyableConfig::default();
        config.set(KeyableConfig {
            mode: match env.get::<String>("KEYABLE_MODE").as_deref() {
                Some("bearer") => Mode::Bearer,
                _ => Mode::Header,
            },
            header: env.get("KEYABLE_KEY").unwrap_or(defaults.header),
            allow_empty_models: env.get("KEYABLE_ALLOW_EMPTY_MODELS").unwrap_or(false),
        });
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
    }
}

laravel::db::migrations!(fn migrations = "database/migrations");
