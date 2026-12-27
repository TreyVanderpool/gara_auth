# common_auth

Common shared authorization and login application connected to a **Gara** server via [`gara_go_lib`](https://github.com/TreyVanderpool/gara_go_lib) under the default application name `common_auth`.

## Overview

Provides a shared user/password sign-on screen and JWT session token API:

- Accepts calling application metadata via **HTTP headers** (instead of query string parameters):
  - `X-App-UUID` *(required)*: Canonical 36-character UUID representing the application requesting sign-on (aliases accepted case-insensitively: `X-App-ID`, `X-Application-UUID`, `X-Application-ID`, `X-UUID`, `App-UUID`, `App-ID`, `app_uuid`, `app_id`, `uuid`).
  - `X-App-Name` *(optional)*: Application display name shown on the login screen (aliases: `X-App`, `X-Application-Name`, `X-Application`, `App-Name`, `App`, `appname`, `app_name`, `application`, `application_name`).
  - `X-Redirect-URL` *(optional)*: Destination URL after successful sign-on or logout (aliases: `X-Redirect`, `X-Return-URL`, `Redirect-URL`, `redirecturl`, `redirect_url`, `redirect`, `returnurl`, `return_url`).
- Issues an HS256-signed JWT session token containing `username`, `name`, `groups`, `app`, `app_uuid`, and `timestamp` (Unix seconds UTC), expiring in **12 hours** (`43200` seconds).
- Signs and verifies each JWT using the per-application HMAC key `app_id + timestamp + secret_text` (concatenation of the lowercase `app_info.id`, decimal Unix `timestamp` stored in the token, and `app_info.secret_text`), enabling the calling application to validate the token directly using the `timestamp` claim and its `secret_text`.
- Sets an `HttpOnly` `auth_token` session cookie (`Max-Age=43200`) and appends `?token=<jwt>` to the redirect URL before returning control to the calling application.
- Connects to MySQL at startup using the `database` (or `mysql`) section of the YAML config file and authenticates against `app_info` (`id`, `name`, `public_key`, `secret_text`), `credentials` (MD5 hex `hash_pass` and optional `expire_time`), `user_groups`, and `auth_groups`.

## Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /login.html`, `GET /`, or `GET /login` | Renders the shared login screen using `X-App-UUID` (required, verified against `app_info`), `X-App-Name` (defaults to `app_info.name`), and `X-Redirect-URL` headers. Returns `400 Bad Request` if `X-App-UUID` is missing/invalid or `401 Unauthorized` if the UUID is not registered in `app_info`. |
| `POST /login` | Accepts HTML form (`userid`, `password`) with `X-App-UUID`, `X-App-Name`, and `X-Redirect-URL` headers, authenticates against MySQL (`app_info`, `credentials`, `user_groups`/`auth_groups`), and redirects (`302 Found`) to `X-Redirect-URL` with `token=<jwt>`, or returns JSON when `Content-Type`/`Accept` is `application/json`. |
| `POST /api/login` | JSON sign-on endpoint accepting `{ userid, password }` with `X-App-UUID`, `X-App-Name`, and `X-Redirect-URL` headers; returns `{ ok, token, token_type, expires_in, expires_at, user, name, groups, app, app_uuid, redirecturl }`. |
| `POST /api/authenticate` | Server-side background authentication API accepting JSON `{ app_uuid, userid, password }` (or `X-App-UUID` header). Validates the application UUID in `app_info`, verifies the MD5 password hash and expiration in `credentials`, loads groups from `user_groups`/`auth_groups`, and returns `{ ok, authenticated, token, token_type, expires_in, expires_at, user_id, user, name, groups, app, app_uuid, public_key }` without setting browser cookies. |
| `GET /verify` or `POST /verify` | Validates a JWT supplied via `Authorization: Bearer <token>`, `?token=<token>`, or the `auth_token` cookie using `app_info.secret_text` (`app_id + timestamp + secret_text`) and returns `{ valid, user, name, groups, app, app_uuid, timestamp, expires_at }`. |
| `GET /logout` or `POST /logout` | Clears the `auth_token` cookie and optionally redirects to `X-Redirect-URL` header. |

### Example Server-Side Authentication Request

```http
POST /common_auth/api/authenticate HTTP/1.1
Host: <gara-host>
Content-Type: application/json

{
  "app_uuid": "550e8400-e29b-41d4-a716-446655440000",
  "userid": "alice",
  "password": "secret"
}
```

### Example Sign-On Request

```http
GET /common_auth/login.html HTTP/1.1
Host: <gara-host>
X-App-UUID: 550e8400-e29b-41d4-a716-446655440000
X-App-Name: Stocks
X-Redirect-URL: /gara_stocks/
```

## Running

```powershell
go run . -config config/common_auth_test.yml
```

### Configuration

Flags (with environment variable fallbacks):

| Flag | Environment Variable | Default | Description |
| --- | --- | --- | --- |
| `-config` | `GARA_CONFIG` | *(empty)* | Path to YAML configuration file loaded at startup |
| `-ws-url` | `GARA_WS_URL` | `ws://localhost:11806` | Gara internal WebSocket server URL |
| `-app` | `GARA_APP_NAME` | `common_auth` | Application name registered at `/__start/<app>` |
| `-app-id` | `GARA_APP_ID` | *(empty)* | Optional UUID sent as the `app_id` handshake header |
| `-dir` | `GARA_STATIC_DIR` | `web` | Directory containing static web files |
| `-jwt-secret` | `AUTH_JWT_SECRET` | *(unused; retained for compatibility)* | Legacy flag; JWTs are signed per application using `app_id + timestamp + app_info.secret_text` |
| `-insecure-tls` | `GARA_INSECURE_TLS` | `false` | Skip TLS verification for self-signed `wss://` servers |

Example YAML configuration (`-config config/common_auth_test.yml`):

```yaml
logging:
  level: trace
  pattern: "%D %-5L %T:%-20.20F:%# %M\n"

auth:
  jwt_secret: "change-me-in-production-auth-secret"
  jwt_issuer: "common_auth"
  cookie_name: "auth_token"

database:
  host: "127.0.0.1"
  port: 3306
  user: "auth_user"
  password: "change-me"
  database: "common_auth"
  max_open_conns: 10
  max_idle_conns: 5
  conn_max_lifetime: "5m"
  conn_timeout: "5s"
```

## Testing

```powershell
go test -v ./...
```
