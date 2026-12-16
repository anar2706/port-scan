# port-scan

A thin HTTP service around ProjectDiscovery [naabu](https://github.com/projectdiscovery/naabu)
and [ffuf](https://github.com/ffuf/ffuf).

It exists so port-scan and fuzz traffic — and any provider rate-limits or IP blocks
it attracts — comes from this dedicated box instead of the main vibe-sec scanner.
The main app calls it over HTTP (`utils/naabu.py`, `utils/ffuf.py`, `PORTSCAN_API` env).

## API

- `GET /health` → `{"status": "ok"}`
- `POST /naabu` → `{"data": [{"ip": ..., "port": ..., "protocol": "tcp"}, ...]}`

  ```json
  { "ip": "93.184.216.34", "top_ports": 1000 }
  ```

- `POST /ffuf` → `{"via": "middleware"|"proxy", "words": 2104, "dropped": 3, "hits": [{"path", "status", "length", "content_type", "redirect", "snippet"}, ...]}`

  ```json
  { "url": "https://app.example.com", "techs": ["nextjs", "nginx"] }
  ```

  Fuzzes `wordlists/base.txt` plus one `wordlists/<tech>.txt` per known tech, at
  10 req/s, GET only, no redirects followed, 15 min cap. Requests go through the
  go-middleware forward proxy (`middleware:8081` on its compose network); when its
  health check fails, through a random `MW_PROXIES` entry. Never direct. Soft-404s
  are dropped (any response shape seen more than 10 times; ffuf `-ac` is off because
  its calibration is unstable through rotating proxies), and so are pages the
  middleware marks `X-Mw-Blocked`.

  The wordlists are built from SecLists (pinned commit) plus short hand-written
  lists by `python wordlists/build.py`; the built files are committed.

## Run

```sh
docker compose up -d --build
curl -s localhost:6600/health
```

`NET_RAW` is granted for naabu's SYN scans (see `docker-compose.yml`).

## Security

There is **no authentication** on the endpoint. Compose binds `:6600` to
localhost; it is exposed to the tailnet with `tailscale serve`.
