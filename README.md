![Laravel Rust Keyable](banners/laravel-rust-keyable.png)

# Laravel Rust Keyable

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-keyable?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-keyable/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-keyable/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-keyable/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-keyable?style=flat-square)](LICENSE.md)

API keys for any model of a [Laravel for Rust](https://laravel.com/rust/docs) app: hashed keys in an `api_keys` table, shown in plain text only once, and middleware that authenticates a request by its key and records when the key was last used.

A Rust take on [givebutter/laravel-keyable](https://github.com/givebutter/laravel-keyable), the base of [filament-keyable](https://github.com/jeffersongoncalves/filament-keyable). Same design as [laravel-go-keyable](https://github.com/jeffersongoncalves/laravel-go-keyable).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
jeffersongoncalves-laravel-rust-keyable = "0.1"
```

```rust
use laravel_rust_keyable::KeyableServiceProvider;

providers.add(KeyableServiceProvider); // the api_keys migration + config
```

| Env | Default | |
|---|---|---|
| `KEYABLE_MODE` | `header` | `header` reads `KEYABLE_KEY`; `bearer` reads `Authorization: Bearer <key>` |
| `KEYABLE_KEY` | `X-Authorization` | the header of header mode |
| `KEYABLE_ALLOW_EMPTY_MODELS` | `false` | accept keys that belong to no model |

## Usage

A key's owner is a `Subject`: its table (stored as `keyable_type`) and its id.

```rust
use laravel_rust_keyable::{Subject, create, find, keys_of, revoke};

let owner = Subject::of::<User>(user.id);
let (key, plain) = create(Some(&owner), Some("CI")).await?; // plain = "<id>|<secret>": show it once
find(&plain).await?;            // Some(key) for a live key, None otherwise
keys_of(&owner).await?;         // live keys, newest first
revoke(key.id).await?;          // soft delete: stops authenticating at once
```

Only the SHA-256 hash of the secret is stored, and it's compared in constant time.

### Middleware

```rust
use laravel_rust_keyable::{ApiKey, Authenticate};

route.get("/api/me", me).middleware(Authenticate);

async fn me(request: Request) -> String {
    let key = request.extension::<ApiKey>().unwrap(); // the key that authenticated the request
    // ...
}
```

`Authenticate` refuses with `401` `{"errors":[{"message":"Unauthorized"}]}` a missing, malformed, unknown, revoked or wrong key, a key whose owner row is gone, and a key of no model unless `KEYABLE_ALLOW_EMPTY_MODELS`. It updates `last_used_at` on success.

## Differences from the PHP package

- No model trait: functions take a `Subject`.
- `find` returns `None` for any invalid key; database failures come back as `Err`.

## Testing

```bash
cargo test
```

## License

MIT. See [LICENSE.md](LICENSE.md).
