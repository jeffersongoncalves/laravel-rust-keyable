use laravel::config::Env;
use laravel::http::Request;
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel_rust_keyable::{
    ApiKey, Authenticate, KeyableServiceProvider, Subject, create, find, keys_of, revoke,
};

#[model]
pub struct User {
    pub id: i64,
    pub name: String,
}

async fn me(request: Request) -> String {
    request
        .extension::<ApiKey>()
        .and_then(|k| k.name.clone())
        .unwrap_or_default()
}

fn app(db: &str, extra: &[(&str, &str)]) -> Application {
    let database = format!("sqlite://target/keyable-{db}.sqlite?mode=rwc");
    let mut env = vec![
        ("APP_ENV", "testing"),
        (
            "APP_KEY",
            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ),
        ("DB_CONNECTION", "primary"),
        ("DATABASE_URL", database.as_str()),
    ];
    env.extend_from_slice(extra);
    Application::configure()
        .replace_env(Env::from_iter(env))
        .with_providers(|providers| {
            providers.add(KeyableServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.get("/api/me", me).middleware(Authenticate);
            });
        })
        .refresh_database()
        .create()
}

async fn user(app: &Application) -> laravel::Result<User> {
    app.scope(async || {
        laravel::db::default_connection()?
            .schema()
            .create("users", |table| {
                table.id();
                table.string("name");
            })
            .await?;
        create!(User { name: "Ana" }).await
    })
    .await
}

#[tokio::test]
async fn create_find_and_revoke() -> laravel::Result<()> {
    let app = app("crud", &[]);
    let ana = user(&app).await?;
    app.scope(async || {
        let owner = Subject::of::<User>(ana.id);
        let (key, plain) = create(Some(&owner), Some("ci")).await?;
        assert_ne!(key.key, plain);
        assert_eq!(key.key.len(), 64, "stored key is a sha256 hash");

        let found = find(&plain).await?.expect("found");
        assert_eq!(found.id, key.id);
        assert_eq!(found.keyable(), Some(owner.clone()));
        for bad in ["", "x", "1|", "abc|def", &format!("{plain}x")] {
            assert!(find(bad).await?.is_none(), "{bad}");
        }
        assert_eq!(keys_of(&owner).await?.len(), 1);

        revoke(key.id).await?;
        assert!(find(&plain).await?.is_none(), "revoked key still found");
        Ok(())
    })
    .await
}

#[tokio::test]
async fn middleware_header_mode() -> laravel::Result<()> {
    let app = app("header", &[]);
    let ana = user(&app).await?;
    let ((key, plain), (_, orphan)) = app
        .scope(async || {
            let owner = Subject::of::<User>(ana.id);
            Ok::<_, laravel::Error>((
                create(Some(&owner), Some("ci")).await?,
                create(None, Some("orphan")).await?,
            ))
        })
        .await?;

    app.get("/api/me").await.assert_status(401);
    app.get("/api/me")
        .header("x-authorization", format!("{plain}x"))
        .await
        .assert_status(401);
    let ok = app
        .get("/api/me")
        .header("x-authorization", plain.clone())
        .await;
    ok.assert_ok();
    assert_eq!(ok.text(), "ci");
    let used = app.scope(async || ApiKey::find(key.id).await).await?;
    assert!(used.unwrap().last_used_at.is_some());

    // Without a model, and when its model is gone, the key is refused.
    app.get("/api/me")
        .header("x-authorization", orphan)
        .await
        .assert_status(401);
    app.scope(async || User::query().filter(User::id.eq(ana.id)).delete().await)
        .await?;
    app.get("/api/me")
        .header("x-authorization", plain)
        .await
        .assert_status(401);
    Ok(())
}

#[tokio::test]
async fn bearer_mode_allows_empty_models() -> laravel::Result<()> {
    let app = app(
        "bearer",
        &[
            ("KEYABLE_MODE", "bearer"),
            ("KEYABLE_ALLOW_EMPTY_MODELS", "true"),
        ],
    );
    let (_, plain) = app
        .scope(async || create(None, Some("service")).await)
        .await?;
    app.get("/api/me")
        .header("x-authorization", plain.clone())
        .await
        .assert_status(401);
    app.get("/api/me")
        .header("authorization", format!("Bearer {plain}"))
        .await
        .assert_ok();
    Ok(())
}
