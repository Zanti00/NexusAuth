# NexusAuth

**Auth Service microservice** for centralized identity, JWT-based auth, RBAC, refresh token rotation, MFA, rate limiting.

- **Node.js 20**
- **TypeScript 5**
- **Fastify 4**
- **PostgreSQL 16**
- **Redis 7**

---

## 1. Project Overview

`NexusAuth` is a standalone stateless authentication API:

- HTTP API only (`Fastify`)
- Auth + session infrastructure for consumer apps
- Issues RS256 access tokens (15m)
- Rotating refresh token flow (7d) in Redis
- Rate limiting, brute-force protection
- Optional TOTP MFA
- RBAC roles/permissions in token claims
- JWKS endpoint for public key discovery

Scope:

- Authentication
- Authorization
- Token lifecycle
- RBAC management
- High security compliance design

---

## 2. Tech Stack

- Runtime: `Node.js 20`
- Language: `TypeScript 5`
- Server: `Fastify 4`
- DB: `PostgreSQL 16`
- Cache/session: `Redis 7`
- Auth libs: `jose`, `bcrypt`, `otplib`
- Logging: `pino`
- Testing: `vitest`

---

## 3. Features

- User registration/login/refresh/logout
- Access token RS256, refresh cookie HttpOnly+Secure+Strict
- MFA enroll/verify/disable (TOTP AES-256-GCM encrypted secret)
- RBAC roles/permissions management
- Rate limiting by IP/email in Redis
- Policy: no password or refresh token plaintext storage
- Fail-early env validation

---

## 4. Architecture Overview

Layered clean architecture:

- `routes` → `controllers` → `services` → `repositories`
- `utils` and `middleware` shared helpers

Fastify server:

- Mounts API routes and middleware
- Exposes `/health`, `/auth/*`, `/auth/.well-known/jwks.json`

PostgreSQL:

- Users, roles, permissions, role assignments
- Seed data in `src/db/seeds/default_roles.sql`

Redis:

- Rate limit counters
- Refresh token hash storage + TTL
- (potentially session-like fast lookups)

---

## 5. Project Structure

```
src/
  app.ts
  server.ts
  config/
    index.ts
  routes/
    auth.routes.ts
    mfa.routes.ts
    rbac.routes.ts
  controllers/
    auth.controller.ts
    mfa.controller.ts
    rbac.controller.ts
  services/
    auth.service.ts
    mfa.service.ts
    rbac.service.ts
    rate-limiter.service.ts
  repositories/
    user.repository.ts
    refresh-token.repository.ts
    role.repository.ts
    rbac.repository.ts
    base.repository.ts
  middleware/
    auth.middleware.ts
    rbac.middleware.ts
    rate-limit.middleware.ts
    error.middleware.ts
  utils/
    crypto.ts
    errors.ts
    jwt.ts
  db/
    index.ts
    redis.ts
    migrations/*.sql
    seeds/*.sql
keys/
tests/
  unit/
  integration/
  fixtures/
```

Key responsibilities:

- `routes`: route definitions, no logic
- `controllers`: request/response mapping
- `services`: business logic, auth work
- `repositories`: SQL + Redis access
- `middleware`: rate limits, auth checks, errors

---

## 6. Installation & Setup

### Prerequisites

- Node.js 20
- PostgreSQL 16
- Redis 7
- `pnpm` (recommended)

### Setup

```bash
cd c:/Projects/NexusAuth
pnpm install
cp .env.example .env
```

#### Run containers (local dev)

```bash
docker compose up -d
```

#### Migrations / seed

```bash
psql "$DATABASE_URL" -f src/db/migrations/001_users.sql
psql "$DATABASE_URL" -f src/db/migrations/002_refresh_tokens.sql
psql "$DATABASE_URL" -f src/db/migrations/003_rbac.sql
psql "$DATABASE_URL" -f src/db/seeds/default_roles.sql
```

#### Database helper scripts

This repo includes convenience shell scripts:

- `run-migrations.sh` - runs all SQL migrations in `src/db/migrations` in order.
- `run-seeders.sh` - runs all SQL seeds in `src/db/seeds` in order.

Linux/macOS/Bash:

```bash
DATABASE_URL="postgres://user:pass@localhost:5432/nexusauth" ./run-migrations.sh
DATABASE_URL="postgres://user:pass@localhost:5432/nexusauth" ./run-seeders.sh
```

PowerShell (Windows, WSL or containers):

```powershell
$env:DATABASE_URL = "postgres://user:pass@localhost:5432/nexusauth"
bash ./run-migrations.sh
bash ./run-seeders.sh
```

If you run in plain Windows cmd, use WSL or Git Bash to execute these scripts.

#### RSA keys

```bash
mkdir keys
openssl genrsa -out keys/private.pem 2048
openssl rsa -in keys/private.pem -pubout -out keys/public.pem
```

#### Pre-start: generate strong MFA key (PowerShell)

If your environment uses older PowerShell (`RandomNumberGenerator.Fill` may be unavailable), run:

```powershell
$bytes = New-Object byte[] 32
$provider = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
$provider.GetBytes($bytes)
$key = [BitConverter]::ToString($bytes) -replace '-',''
$key | Set-Clipboard
Write-Host "Copied key: $key"
```

Then set `MFA_ENCRYPTION_KEY` in `.env` with the copied value.

#### Start

{

```bash
pnpm dev
```

Check health:
}

- `GET http://localhost:3001/health` → `{ "status": "ok" }`

---

## 7. Environment Variables (`.env.example`)

```env
# Database
DATABASE_URL=postgresql://user:pass@localhost:5432/nexusauth

# Redis
REDIS_URL=redis://localhost:6379

# JWT keys
JWT_PRIVATE_KEY_PATH=keys/private.pem
JWT_PUBLIC_KEY_PATH=keys/public.pem

# MFA secret encryption
MFA_ENCRYPTION_KEY=0123456789abcdef0123456789abcdef

# Token TTL (defaults if omitted)
JWT_ACCESS_TOKEN_TTL=900
JWT_REFRESH_TOKEN_TTL=604800

# Rate limits
RATE_LIMIT_LOGIN_MAX=10
RATE_LIMIT_LOGIN_EMAIL_MAX=5
RATE_LIMIT_WINDOW_SECONDS=900

# Server
PORT=3001
NODE_ENV=development
```

---

## 8. API Documentation

### Auth endpoints

- `POST /auth/register`
- `POST /auth/login`
- `POST /auth/refresh`
- `POST /auth/logout`
- `GET /auth/.well-known/jwks.json`

### MFA endpoints

- `POST /auth/mfa/enroll`
- `POST /auth/mfa/verify`
- `POST /auth/mfa/disable`

### RBAC endpoints

- `GET /auth/rbac/roles`
- `POST /auth/rbac/roles`
- `GET /auth/rbac/permissions`
- `POST /auth/rbac/users/:id/roles`
- `DELETE /auth/rbac/users/:id/roles/:roleId`

### Example login request

```http
POST /auth/login
Content-Type: application/json

{
  "email": "user@example.com",
  "password": "Password123!"
}
```

Response 200:

```json
{
  "accessToken": "eyJ...jwt"
}
```

Refresh token via `Set-Cookie: refreshToken=...; HttpOnly; Secure; SameSite=Strict`

---

## 9. NPM Scripts

- `dev`: `tsx watch src/server.ts`
- `build`: `tsc`
- `start`: `node dist/server.js`
- `test`: `vitest run`
- `test:watch`: `vitest`

Suggested extras:

- `lint`: `eslint '**/*.ts' --fix`
- `coverage`: `vitest run --coverage`

---

## 10. Best Practices Implemented

- Type-safe TS layers
- Zod/validation in schemas (route/body)
- Centralized `AppError` + `error.middleware`
- `pino` logging from Fastify
- Helmet + CORS headers
- Rate limiter before DB queries
- RBAC guard on admin routes
- One-way hashed secrets (`bcrypt`)
- Token rotation with secure cookie

---

## 11. Performance Considerations

- Redis for:
  - rate limit counters
  - refresh token store TTL
- Postgres:
  - canonical relational data
  - role joins
- Non-blocking:
  - async/await
  - no synchronous crypto
- Connection pooling in `pg` driver (default)
- Keep access tokens short TTL to avoid DB check

---

## 12. Contributing Guidelines

- Branch style: `feature/<short>`, `fix/<short>`
- PR title: concise + issue link
- Test coverage required: new logic + edge cases
- No migration edits; add `004_*.sql`
- Lint + `pnpm test` before review

---

## 13. License & Author

```md
MIT License
```

- Author: project maintainer (set name/email in `package.json`)
- Add contributor/copyright line

---

## Quick test commands

```bash
pnpm test
pnpm test:watch
pnpm test --coverage
```

> Integration tests require Docker Postgres/Redis up.  
> `docker compose up -d` before `pnpm test` if using full integration suite.

## Bonus: What to test now

- `register` success/duplication/missing fields
- `login` success/wrong pass/unknown email/rate limit
- `refresh` rotation + expired + revoked
- `logout` revocation
- `mfa` flow
- `rbac` admin enforcement
