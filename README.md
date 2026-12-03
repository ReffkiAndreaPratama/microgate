# MicroGate

**API gateway.** routing, auth, rate-limit, retry, logging, health. Built on **[Gosta](https://github.com/ReffkiAndreaPratama/Gosta)**. **Terpisah dari socialdl.**

## Install

```bash
git clone https://github.com/ReffkiAndreaPratama/microgate.git
cd microgate
go build .                       # produces ./microgate
# Go 1.22+. `Gosta` from github.com/ReffkiAndreaPratama/Gosta@master.
```

## Config (`microgate.json`)

```json
{
  "listen": "127.0.0.1:8080",
  "health": "/health",
  "routes": [
    {
      "name": "api",
      "path": "/api",
      "upstream": "http://127.0.0.1:9000",
      "strip_prefix": true,
      "auth": { "type": "bearer", "token": "secret" },
      "rate_limit_per_min": 100,
      "retry": 1
    }
  ]
}
```

`auth.type`: `none | bearer | apikey | basic`. apikey uses `key` header (default `X-API-Key`) + `token`. basic uses `user`+`pass`. Longest-prefix match. `strip_prefix`. 

## Run

```bash
./microgate -c microgate.json
./microgate -c microgate.json --listen 0.0.0.0:8080
# no config -> just /health
```

Health `GET /health`. Protected routes return `401`. Rate-limited `429`. Retries `5xx`. `X-Forwarded-*`. 

Verified locally: `/health`, `401` without token, reverse proxy `strip_prefix` with `Bearer`.

## License

MIT.
