# The Dorian Wall v2

A simplified, professional cloud storage proof-of-concept built around **post-quantum authentication** and **encrypted file storage**.

## 🔐 Cryptography Stack
- **ML-DSA-65** (FIPS 204) — Digital signatures for authentication
- **ML-KEM-768** (FIPS 203) — Key encapsulation for key exchange
- **AES-256-GCM** — File encryption (client-side E2E + server-side envelope)
- **liboqs-python** (server) / **@noble/post-quantum** (browser via HTMX)

## 🏗️ Architecture

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│   Browser   │────▶│  FastAPI    │────▶│   KMS       │
│  (HTMX/JS)  │     │  (App)      │     │  (Daemon)   │
└─────────────┘     └──────┬──────┘     └──────┬──────┘
                           │                   │
                    ┌──────▼──────┐     ┌──────▼──────┐
                    │ PostgreSQL  │     │  master.key │
                    │  (Metadata) │     │  (0600)     │
                    └─────────────┘     └─────────────┘
                           │
                    ┌──────▼──────┐
                    │  Storage/   │
                    │ (Encrypted  │
                    │  Blobs)     │
                    └─────────────┘
```

## ✨ Features

### User Dashboard (`/ui`)
- **File browser** with nested folders, drag-drop upload, versioning
- **End-to-end encryption** — files encrypted in browser before upload
- **Cryptographic sharing** — re-wrap file keys to recipient's ML-KEM key
- **Search, filter, bulk actions**
- **Settings** — password change, session management, key export

### Admin Dashboard (`/admin`)
- **Analytics** — storage usage, active users, upload trends, share graphs (Chart.js)
- **User management** — list, promote/demote admin, lock/unlock, revoke sessions, delete
- **Audit logs** — searchable, filterable security event log with severity levels
- **System settings** — rate limits, upload caps, token TTL, maintenance mode (runtime)
- **File oversight** — browse all files, force-delete, view share trees

## 🚀 Quick Start

### Prerequisites
- Python 3.11+
- PostgreSQL 15+
- Redis 7+
- `liboqs` development headers (or use Docker)

### Installation (Local)
```bash
cd Dorian_Wall_v2

# Install Python deps
pip install -r server/requirements.txt

# Build liboqs (if not system-installed)
# See: https://github.com/open-quantum-safe/liboqs-python

# Configure
cp server/.env.example server/.env
# Edit server/.env with your DB/Redis/KMS paths

# Initialize DB
python -m server.migrate

# Start KMS (terminal 1)
python -m kms.daemon

# Start App (terminal 2)
python -m server.main
```

### Initialize a local SQLite database

The repository does not include a database or user data. Create a fresh local
database and storage directory with:

```bash
python -m scripts.init_db
```

This creates `drive.db` from the SQLAlchemy models and creates the local
`storage/` directory. These are runtime files and are intentionally excluded
from Git by `.gitignore`.

For a PostgreSQL deployment, set `QAD_DATABASE_URL` in `server/.env` and run
the same initializer:

```bash
QAD_DATABASE_URL=postgresql+psycopg://USER:PASSWORD@HOST:5432/DATABASE \
  python -m scripts.init_db
```

The initializer uses SQLAlchemy `create_all` for a new installation. The
Alembic command in `server/migrate.py` is reserved for future versioned
migrations.

Copy `server/.env.example` to `server/.env` only for local configuration. Do
not commit `.env`, private keys, identity backups, databases, or encrypted
storage data.

### Docker (Recommended)
```bash
export POSTGRES_PASSWORD='use-a-strong-local-password'
docker compose up --build
```
Visit `https://localhost:8443/ui` (user) or `https://localhost:8443/admin` (admin)

**First run** generates a self-signed TLS cert. Browser will show a warning — click through.

## 📁 Project Structure

```
Dorian_Wall_v2/
├── server/
│   ├── main.py              # FastAPI app factory, lifespan, middleware
│   ├── config.py            # Pydantic settings (QAD_* env vars)
│   ├── models.py            # SQLAlchemy models
│   ├── database.py          # DB engine, session, migrations
│   ├── migrate.py           # Alembic migration runner
│   ├── alembic.ini          # Alembic config
│   ├── migrations/          # Database migrations
│   ├── services/
│   │   ├── crypto.py        # PQC wrappers, HKDF, tokens, FileVault
│   │   ├── kms.py           # KMS client (Unix socket)
│   │   ├── auth.py          # Registration, handshake, sessions
│   │   ├── storage.py       # File/folder/share operations
│   │   └── admin.py         # Admin operations, analytics, audit
│   ├── routers/
│   │   ├── auth.py          # /register, /session/*, /logout
│   │   ├── drive.py         # /drive/* (files, folders, shares)
│   │   ├── admin.py         # /admin/* (analytics, users, audit, settings)
│   │   └── ui.py            # HTMX partials for dashboard
│   ├── deps.py              # FastAPI dependencies (auth, rate limit)
│   ├── security.py          # Rate limiting, headers, validation
│   ├── templates/           # Jinja2 templates (base, drive, admin, settings, partials)
│   └── static/              # Static assets
├── kms/
│   ├── daemon.py            # Unix socket KMS daemon
│   └── __init__.py
├── tests/
│   ├── test_auth.py         # 20 assertions — handshake, token lifecycle
│   ├── test_e2e.py          # 22 assertions — server cannot read files
│   ├── test_sharing.py      # 31 assertions — share/revoke/delete authz
│   ├── test_security.py     # 26 assertions — 10 findings stay closed
│   └── conftest.py          # Pytest fixtures
├── docker-compose.yml
├── server/Dockerfile
├── kms/Dockerfile
└── server/.env.example
```

## 🔐 Authentication Flow

```
1. REGISTER
   Client: Generates ML-DSA-65 (sign) + ML-KEM-768 (encrypt) keypairs
   Client: Seals secret keys in localStorage (PBKDF2, 600k iter)
   Client: POST /register {account_id, password, sig_pub, kem_pub}
   Server: Stores password hash (Argon2id), both public keys

2. HANDSHAKE (/session/init)
   Client: Generates ephemeral ML-KEM keypair
   Client: POST /session/init {account_id, kem_pub}
   Server: Encap against client KEM pub → (ciphertext, shared_secret)
   Server: Stores {session_id, account_id, shared_secret, challenge} in Redis (TTL)
   Server: Returns {session_id, ciphertext, challenge}

3. AUTH (/session/auth)
   Client: Decaps ciphertext → shared_secret
   Client: Signs challenge with ML-DSA secret key
   Client: POST /session/auth {session_id, password, signature}
   Server: Verifies password (Argon2id) + signature (ML-DSA)
   Server: HKDF(kem_shared_secret, QRNG, context) → session_key
   Server: Issues ML-DSA-signed JWT (10 min, scopes: drive:read/write, admin?)
   Server: Returns {token, scope, session_key_fingerprint}
```

## 🔒 Encryption Model

### Client-Side (E2E)
```
Upload:
  file_key = random(32)
  ciphertext = AES-GCM(file_key, plaintext)
  grant = ML-KEM.encap(recipient_kem_pub, file_key)  # for self + each share
  Upload: ciphertext + grants

Download:
  grant = fetch /drive/files/{id}/key
  file_key = ML-KEM.decap(own_kem_priv, grant.kem_ciphertext)
  plaintext = AES-GCM.decrypt(file_key, ciphertext)
```

### Server-Side (Envelope)
```
At rest: FileVault encrypts ciphertext again with per-file key from KMS
KMS: master_key → HKDF("file-key|{file_id}") → data_key
     AES-GCM(data_key, client_ciphertext) → stored blob
```

## 🧪 Testing
```bash
cd tests
python test_auth.py      # 20 assertions — handshake, token lifecycle
python test_e2e.py       # 22 assertions — server cannot read files
python test_sharing.py   # 31 assertions — share/revoke/delete authz
python test_security.py  # 26 assertions — 10 findings stay closed

# Or all at once
pytest -v
```

## 🔧 Configuration

All settings via `QAD_*` environment variables (see `server/.env.example`):

| Variable | Default | Description |
|----------|---------|-------------|
| `QAD_DATABASE_URL` | postgresql://... | PostgreSQL connection string |
| `QAD_REDIS_URL` | redis://localhost:6379/0 | Redis for handshake sessions |
| `QAD_KMS_SOCKET` | ~/.local/share/quantum-auth-kms/kms.sock | KMS Unix socket path |
| `QAD_MAX_UPLOAD_MB` | 25 | Max upload size |
| `QAD_TOKEN_TTL_SECONDS` | 600 | Session token lifetime |
| `QAD_RATE_LIMIT_*_PER_MIN` | various | Per-IP rate limits |

## 📄 License
MIT — see [LICENSE](LICENSE)
