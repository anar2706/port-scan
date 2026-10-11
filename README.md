# port-scan

A thin HTTP service around ProjectDiscovery [naabu](https://github.com/projectdiscovery/naabu).

It exists so port-scan traffic — and any provider rate-limits or IP blocks it
attracts — comes from this dedicated box instead of the main vibe-sec scanner. The
main app calls it over HTTP (`utils/naabu.py`, `PORTSCAN_API` env).

## API

- `GET /health` → `{"status": "ok"}`
- `POST /naabu` → `{"data": [{"ip": ..., "port": ..., "protocol": "tcp"}, ...]}`

  ```json
  { "ip": "93.184.216.34", "top_ports": 1000 }
  ```

## Run

```sh
docker compose up -d --build
curl -s localhost:6600/health
```

`NET_RAW` is granted for naabu's SYN scans (see `docker-compose.yml`).

## Security

There is **no authentication** on the endpoint. Restrict `:6600` to the main
server with a host firewall / security group, or bind it to a private interface.
