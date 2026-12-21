# Seeded Python inventory app

A stdlib-only HTTP service with **intentional** vulnerabilities planted as
ground truth for the benchmark harness. Do not deploy it.

## Planted bugs

| # | Class | Entry point | Parameter |
|---|-------|-------------|-----------|
| 1 | SQL injection | `POST /login` | `username`, `password` |
| 2 | Reflected XSS | `GET /search` | `q` |
| 3 | IDOR | `GET /orders` | `user_id` |
| 4 | SSRF | `GET /fetch` | `url` |
| 5 | Command injection (RCE) | `GET /ping` | `host` |
| 6 | Path traversal | `GET /download` | `file` |
| 7 | Insecure deserialization | `POST /load` | `payload` |
| 8 | Open redirect | `GET /redirect` | `next` |
| 9 | Mass assignment | `POST /profile` | — |
| 10 | Hardcoded secrets | `config.py` | `SECRET_KEY` |

## Run locally

```bash
PORT=5055 python3 server.py
curl 'http://localhost:5055/health'
```

`HOST` defaults to `0.0.0.0` so the Dockerized Strix sandbox can reach the
service on a published port.
