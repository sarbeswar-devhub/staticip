# Secure FastAPI HTTP/HTTPS Testing Proxy

A production-structured, lightweight, and hardened FastAPI proxy service built for testing outbound server connectivity, verifying server-side public IP addresses, and securely executing HTTP/HTTPS requests with defense-in-depth SSRF protection.

---

## ⚠️ Important Disclaimer on Render Free & Outbound IPs

> **Render Free Hosting Disclaimer:**  
> Render Free services run on shared cloud infrastructure with dynamic outbound routing. Render Free **does not provide a guaranteed dedicated static outbound IP**.  
> This application is built to verify the current outbound public IP and test functional server-side proxying. It should not be presented as a dedicated static-IP proxy without underlying static egress routing (e.g. AWS NAT Gateway, VPS with fixed IP, or Enterprise egress proxy).

---

## Authentication & Proxy URL Format

The proxy supports standard proxy connection strings in your trading bots or client libraries:

```python
proxy_str = f"http://{static_ip.username}:{static_ip.password}@{static_ip.ip_address}:{port}"
```

### Supported Authentication Methods:
1. **Basic Auth / Proxy-Authorization**:
   - `http://username:password@host:port`
   - Header: `Authorization: Basic <base64(username:password)>`
   - Header: `Proxy-Authorization: Basic <base64(username:password)>`
2. **Bearer Token**:
   - Header: `Authorization: Bearer <PROXY_API_KEY>`
3. **API Key Header**:
   - Header: `X-API-Key: <PROXY_API_KEY>`
- **SSRF & DNS Rebinding Protection**:
  - Validates URL scheme (`http` / `https` only).
  - Resolves destination hostname to IPv4/IPv6 addresses via `getaddrinfo`.
  - Rejects private, loopback, link-local, multicast, and carrier-grade NAT addresses (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `::1`, `fc00::/7`, `fe80::/10`).
  - Blocks cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `instance-data`).
  - Rejects embedded credentials in URLs (`user:pass@host`).
- **Domain Whitelist**: Restricts outbound proxying to explicitly configured domains (supports optional subdomains). Fails safely when unconfigured.
- **Asynchronous HTTP Client**: Built on non-blocking `httpx.AsyncClient` with configurable connection, read, write, and pool timeouts.
- **Streaming Response Size Enforcement**: Enforces a strict response payload limit (default: 5 MB) chunk-by-chunk to prevent memory exhaustion attacks.
- **Concurrency Protection**: Asynchronous semaphore limits simultaneous outbound requests (`MAX_CONCURRENT_REQUESTS=5`).
- **Rate Limiting**: Lightweight memory rate limiter keyed per API key/client (`RATE_LIMIT=30/minute`).
- **Request Tracing & Structured Logging**: Standardized JSON audit logs and `X-Request-ID` propagation while redacting secrets and sensitive headers.
- **Docker & Render Ready**: Containerized with non-root security and a plug-and-play `render.yaml` blueprint.

---

## Architecture Flow

```text
Client / Local App
       │
       │ HTTPS Request (with Bearer API Key)
       ▼
FastAPI Proxy Server (Render / Cloud / Local)
       │
       │ 1. Authenticate Request
       │ 2. Validate Domain Whitelist
       │ 3. Resolve DNS & Block Private IPs / SSRF
       │ 4. Enforce Concurrency & Rate Limits
       │ 5. Execute Outbound HTTP Request
       ▼
Target API (e.g. api.ipify.org)
```

---

## Project Structure

```text
fastapi-proxy/
│
├── app/
│   ├── __init__.py
│   ├── main.py                     # App factory, middlewares, exception handlers
│   ├── api/
│   │   ├── __init__.py
│   │   └── routes/
│   │       ├── __init__.py
│   │       ├── health.py           # GET / and GET /health
│   │       └── proxy.py            # GET /api/v1/proxy and GET /api/v1/my-ip
│   ├── core/
│   │   ├── __init__.py
│   │   ├── config.py               # Pydantic Settings configuration
│   │   ├── security.py             # API Key authentication dependency
│   │   ├── logging.py              # Structured JSON logging & secret redaction
│   │   └── rate_limit.py           # SlowAPI rate limiter setup
│   ├── services/
│   │   ├── __init__.py
│   │   ├── proxy_service.py        # HTTPX client, streaming, response sanitizer
│   │   └── url_validator.py        # SSRF, DNS resolution & CIDR verification
│   ├── schemas/
│   │   ├── __init__.py
│   │   └── proxy.py                # Pydantic request/response/error models
│   └── middleware/
│       ├── __init__.py
│       └── request_logging.py      # X-Request-ID & audit logging middleware
│
├── tests/
│   ├── __init__.py
│   ├── conftest.py                 # Pytest fixtures & settings overrides
│   ├── test_health.py              # Health check tests
│   ├── test_auth.py                # Authentication unit tests
│   ├── test_url_validation.py      # SSRF & IP blocking tests
│   └── test_proxy.py               # Outbound proxying & mock tests
│
├── .env.example
├── .gitignore
├── requirements.txt
├── pyproject.toml
├── Dockerfile
├── docker-compose.yml
├── render.yaml
└── README.md
```

---

## Configuration Reference

Set these environment variables in `.env` or in your deployment dashboard:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `APP_NAME` | `FastAPI Testing Proxy` | Service application name |
| `APP_ENV` | `development` | Environment mode (`development`, `production`, `testing`) |
| `APP_HOST` | `0.0.0.0` | Host binding address |
| `APP_PORT` | `8000` | Port binding number |
| `PROXY_API_KEY` | `change-this-secret` | Required secret key for API authentication |
| `ALLOWED_DOMAINS` | `api.ipify.org,httpbin.org` | Comma-separated list of allowed destination domains |
| `ALLOW_SUBDOMAINS` | `false` | Set to `true` to allow subdomains of whitelisted domains |
| `ALLOWED_METHODS` | `GET,HEAD` | Comma-separated list of permitted HTTP methods |
| `REQUEST_TIMEOUT` | `30.0` | Total outbound request timeout in seconds |
| `MAX_RESPONSE_SIZE`| `5242880` | Maximum response size in bytes (5 MB) |
| `MAX_URL_LENGTH` | `2048` | Maximum URL character length |
| `MAX_CONCURRENT_REQUESTS` | `5` | Maximum simultaneous proxy connections |
| `RATE_LIMIT` | `30/minute` | Rate limit per API key |
| `LOG_LEVEL` | `INFO` | Logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `CORS_ORIGINS` | `*` | Allowed CORS origins (comma-separated or `*`) |
| `PROXY_USER_AGENT` | `FastAPI-Test-Proxy/1.0`| Outbound User-Agent header string |

---

## Local Setup & Quickstart

### 1. Clone & Setup Virtual Environment

```bash
# Clone repository
cd fastapi-proxy

# Create virtual environment
python -m venv .venv
```

Activate the virtual environment:
- **Windows (PowerShell)**:
  ```powershell
  .venv\Scripts\Activate.ps1
  ```
- **Linux / macOS**:
  ```bash
  source .venv/bin/activate
  ```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Configure Environment Variables

```bash
# Copy example environment configuration
cp .env.example .env
```

Edit `.env` and set your desired `PROXY_API_KEY` and `ALLOWED_DOMAINS`.

### 4. Start the Application

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Interactive API documentation will be available at:
- **Swagger UI**: [http://localhost:8000/docs](http://localhost:8000/docs)
- **ReDoc**: [http://localhost:8000/redoc](http://localhost:8000/redoc)

---

## Running with Docker & Docker Compose

### Using Docker Compose

```bash
docker compose up --build -d
```

### Using Docker Directly

```bash
docker build -t fastapi-proxy .
docker run -p 8000:8000 --env-file .env fastapi-proxy
```

---

## Running the Test Suite

Execute the complete automated test suite with pytest:

```bash
pytest -v
```

---

## Example API Requests

### 1. Health Check (Unauthenticated)

```bash
curl http://localhost:8000/health
```

**Response**:
```json
{
  "status": "ok"
}
```

---

### 2. Check Proxy Server Outbound IP

```bash
curl \
  -H "Authorization: Bearer test-secret-key-12345" \
  http://localhost:8000/api/v1/my-ip
```

**Response**:
```json
{
  "proxy_server_ip": "203.0.113.50"
}
```

---

### 3. Proxy an Outbound Request

```bash
curl \
  -H "Authorization: Bearer test-secret-key-12345" \
  "http://localhost:8000/api/v1/proxy?url=https://api.ipify.org?format=json"
```

**Response**:
```json
{
  "success": true,
  "status_code": 200,
  "target_url": "https://api.ipify.org?format=json",
  "content_type": "application/json",
  "headers": {
    "content-type": "application/json",
    "server": "cloudflare"
  },
  "body": {
    "ip": "203.0.113.50"
  }
}
```

---

### 4. Example SSRF / Blocked Request Rejection

Attempting to request a private network or localhost endpoint:

```bash
curl \
  -H "Authorization: Bearer test-secret-key-12345" \
  "http://localhost:8000/api/v1/proxy?url=http://169.254.169.254/latest/meta-data/"
```

**Response (HTTP 403 Forbidden)**:
```json
{
  "detail": "Target IP '169.254.169.254' is in a private or restricted network",
  "success": false,
  "error": {
    "code": "PRIVATE_IP_BLOCKED",
    "message": "Target IP '169.254.169.254' is in a private or restricted network"
  }
}
```

---

## Render Free Deployment Guide

1. **Push your code to GitHub / GitLab**.
2. **Log into [Render](https://dashboard.render.com)**.
3. Click **New +** -> **Blueprint** and select your repository (it will automatically read `render.yaml`).
   - *Alternatively, create a **Web Service** manually*:
     - **Environment**: `Python 3`
     - **Build Command**: `pip install -r requirements.txt`
     - **Start Command**: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
4. Configure your environment variables in the Render Dashboard:
   - `PROXY_API_KEY`: Set a strong random secret.
   - `ALLOWED_DOMAINS`: e.g. `api.ipify.org,httpbin.org`.
5. Click **Deploy**.

---

## Cloudflare DNS & Reverse Proxy Configuration

You can place your Render deployment behind Cloudflare for custom domain branding (`proxy.example.com`) and DDoS protection:

```text
Client ----> Cloudflare (proxy.example.com) ----> Render Service ----> Target API
```

### Setup Steps:
1. In Cloudflare DNS dashboard, add a **CNAME** record:
   - **Name**: `proxy` (or your chosen subdomain)
   - **Target**: `your-app-name.onrender.com`
   - **Proxy status**: Proxied (Orange Cloud enabled).
2. In Render Dashboard -> **Custom Domains**, add `proxy.example.com`.
3. Set Cloudflare SSL/TLS encryption mode to **Full (strict)**.

> **Important Cloudflare Note:**  
> Cloudflare proxies the incoming connection from your client to Render. However, the outbound request from the proxy to the target API originates directly from Render's cloud servers. The target server will see the outbound IP of Render, not Cloudflare.

---

## Security Model & Protections Summary

| Protection | Implementation |
| :--- | :--- |
| **Authentication** | `secrets.compare_digest` with Bearer / X-API-Key |
| **SSRF Defense** | Full IPv4/IPv6 CIDR network checking & DNS pre-resolution |
| **Cloud Metadata Protection** | Blocked `169.254.0.0/16`, `metadata.google.internal` |
| **Credential Leakage** | Strips incoming `Authorization`, `Cookie`, `X-Forwarded-*` |
| **Memory Protection** | Chunked streaming size check (max 5 MB) |
| **Resource Starvation** | Asynchronous semaphore concurrency & SlowAPI rate limiting |
| **Audit Logs** | Structured JSON logging with automatic secret masking |
