# CA Manager

A self-hosted private Certificate Authority manager built with Flask. Issue, renew, and revoke TLS certificates for your homelab services — no command-line required.

## Features

- **Root CA management** — initialize and manage your own Root CA
- **Certificate issuance** — 2048-bit RSA certificates with custom SANs (DNS and IP addresses)
- **Certificate renewal** — renew with one click, preserving all SANs
- **Certificate revocation** — with automatic CRL regeneration
- **Full-chain download** — certificate + Root CA concatenated (`.pem`)
- **PKCS#12 export** — bundled cert + key + CA (`.p12`, no password)
- **Role-based access** — admin, operator (can issue/renew), viewer (read-only)
- **Two-factor authentication** — TOTP per user (optional)
- **Single sign-on** — OpenID Connect login (authentik, Keycloak, Authelia, …) with group-to-role mapping
- **Audit log** — track all important actions
- **Dashboard search** — filter certificates by domain or status

## Quick start

### Docker Compose

```bash
cp .env.example .env   # optionally set SECRET_KEY (see below)

# Run the published image (ghcr.io/isnubi/ca-manager:latest)
docker compose up -d

# …or build the image from this checkout
docker compose -f docker-compose.build.yml up -d --build
```

Set `CA_MANAGER_IMAGE` to pin another tag, e.g. `CA_MANAGER_IMAGE=ghcr.io/isnubi/ca-manager:1.2.0 docker compose up -d`.

Open [http://localhost:5000](http://localhost:5000) and create your admin account on first launch.

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `SECRET_KEY` | *(random, generated on first start)* | Session signing secret. If unset, shorter than 32 characters, or a published placeholder, a random key is generated and stored in `DATA_DIR/secret_key`. Generate one with `python -c "import secrets; print(secrets.token_hex(32))"`. |
| `SESSION_COOKIE_SECURE` | `false` | Set to `true` when the app is served over HTTPS, so session cookies are never sent in clear text. |
| `DATA_DIR` | `/app/data` | SQLite database location |
| `CA_DIR` | `/opt/private-ca` | CA keys and certificate files |

CA subject fields (Country, Org, etc.) are configurable in the Settings page after login.

### Security notes

- All forms are protected against CSRF; session cookies are `HttpOnly` and `SameSite=Lax`.
- Domains and SANs must be plain hostnames (optionally `*.` wildcard) or IP addresses.
- After 5 failed password or TOTP attempts an account is locked for 15 minutes.
- Changing a password or TOTP setting signs the user out of every other session.

## Single sign-on (OpenID Connect)

CA Manager can sign users in through any OpenID Connect provider. SSO is enabled when
`OIDC_ISSUER` (or `OIDC_DISCOVERY_URL`) and `OIDC_CLIENT_ID` are set; a **Sign in with …**
button then appears on the login page. The flow uses the authorization code grant with PKCE,
and ID tokens are verified (signature, issuer, audience, nonce) against the provider's keys.

### authentik example

1. In authentik, **Applications → Providers → Create → OAuth2/OpenID Provider**:
   - Client type: *Confidential*
   - Redirect URIs: `https://ca.example.com/login/sso/callback` (strict)
   - Scopes: keep `openid`, `email`, `profile` (the `profile` scope includes `groups`)
   - Signing key: select a certificate (RS256)
2. Create an **Application** using this provider (slug e.g. `ca-manager`). Optionally bind
   groups or policies to it to restrict who can log in.
3. Configure CA Manager:

```env
OIDC_ISSUER=https://authentik.example.com/application/o/ca-manager/
OIDC_CLIENT_ID=<client id>
OIDC_CLIENT_SECRET=<client secret>
OIDC_REDIRECT_URI=https://ca.example.com/login/sso/callback
OIDC_PROVIDER_NAME=authentik
OIDC_ADMIN_GROUPS=ca-admins
OIDC_OPERATOR_GROUPS=ca-operators
```

Set the provider's **Post logout redirect URI** to `https://ca.example.com/login` so that
signing out of CA Manager also ends the authentik session and comes back to the login page.

### Variables

| Variable | Default | Description |
|---|---|---|
| `OIDC_ISSUER` | — | Issuer URL; discovery is read from `<issuer>/.well-known/openid-configuration`. |
| `OIDC_DISCOVERY_URL` | — | Full discovery URL, if it does not follow the pattern above. |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | — | Client credentials. Without a secret the client is treated as public (PKCE only). |
| `OIDC_REDIRECT_URI` | derived from the request | Set it when running behind a reverse proxy, e.g. `https://ca.example.com/login/sso/callback`. |
| `OIDC_SCOPES` | `openid profile email` | Requested scopes (`openid` is always added). |
| `OIDC_PROVIDER_NAME` | `SSO` | Label of the login button. |
| `OIDC_USERNAME_CLAIM` | `preferred_username` | Claim used as the username (falls back to `email`, then `sub`). |
| `OIDC_GROUPS_CLAIM` | `groups` | Claim holding the user's groups. |
| `OIDC_ADMIN_GROUPS` / `OIDC_OPERATOR_GROUPS` / `OIDC_VIEWER_GROUPS` | — | Comma-separated groups mapped to roles. When any is set, the role is synced from the groups at every SSO login (highest role wins). |
| `OIDC_DEFAULT_ROLE` | `viewer` | Role for users in none of the mapped groups (or for every new user without group mapping). `none` refuses them. |
| `OIDC_AUTO_CREATE` | `true` | Create local accounts on first SSO login. When `false`, only already-linked accounts can sign in. |
| `OIDC_LINK_EXISTING_USERS` | `false` | Link an SSO identity to an existing local account with the same username on first login. Only enable it if usernames at the provider cannot be chosen by users. |
| `OIDC_DISABLE_PASSWORD_LOGIN` | `false` | Hide the password form and refuse password logins. |
| `OIDC_LOGOUT_FROM_PROVIDER` | `true` | On logout, also end the session at the provider (RP-initiated logout) when it supports it. |

Notes:

- Accounts are matched by the provider's `sub` claim. Accounts created by SSO have no local
  password (an admin can set one from **Users**) and show an **SSO** badge.
- On a fresh install, the setup page also offers SSO: the first account to sign in becomes admin.
- Local TOTP is not asked for SSO logins — configure MFA in your identity provider.
- The API keeps using `X-API-Key` authentication.

## Development

Run the test suite (requires `openssl` on the PATH):

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r app/requirements.txt -r requirements-dev.txt
pytest --cov=app
```

Or in Docker, without installing anything locally:

```bash
docker run --rm -v "$PWD":/src -w /src python:3.12-slim \
  sh -c "pip install -q -r app/requirements.txt -r requirements-dev.txt && pytest"
```

GitHub Actions runs the tests on every push and pull request (`.github/workflows/tests.yml`),
and builds the Docker image on pull requests, pushes it to GHCR on `main` and version tags
(`.github/workflows/docker-publish.yml`).

## Roles

| Role | Issue | Renew | Revoke | Users | Settings |
|---|:---:|:---:|:---:|:---:|:---:|
| Admin | ✓ | ✓ | ✓ | ✓ | ✓ |
| Operator | ✓ | ✓ | — | — | — |
| Viewer | — | — | — | — | — |

All roles can view certificates and download the CA certificate. Admins can also download private keys and export PKCS#12 bundles.

## Trust setup

After initializing the CA, download `rootCA.pem` from the CA Certificate page and add it to your system/browser trust store:

**Linux:**
```bash
sudo cp rootCA.pem /usr/local/share/ca-certificates/homelab-ca.crt
sudo update-ca-certificates
```

**macOS:**
```bash
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain rootCA.pem
```

**Windows:** Double-click the `.pem` file → Install Certificate → Local Machine → Trusted Root Certification Authorities.

## Data persistence

Two Docker volumes are used:

- `ca_data` → `/opt/private-ca` — CA key, certificate, and all issued cert/key files
- `app_data` → `/app/data` — SQLite database (users, cert records, settings, audit log)

Back these up regularly. The CA private key (`rootCA.key`) is the most sensitive file — treat it accordingly.

## Migrating from a script-managed CA

If you previously managed your CA with `ca-manager.sh` and want to move to this Docker application, see **[MIGRATION.md](MIGRATION.md)** for the full step-by-step guide.

The short version: archive your `/opt/private-ca` directory, inject it into the Docker volume, then run `python cli.py import-ca` — no certificates need to be reissued and clients do not need to re-import the Root CA.

## REST API

CA Manager exposes a JSON API at `/api/`. Authenticate every request with an `X-API-Key` header. Keys are generated per-user in **My Account → API Keys**.

See **[API.md](API.md)** for the full endpoint reference.

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r app/requirements.txt
DATA_DIR=./data CA_DIR=./ca-files python start.py
```
