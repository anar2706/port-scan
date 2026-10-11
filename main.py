"""Port-scan service — a thin HTTP wrapper around ProjectDiscovery naabu.

Runs on a dedicated server so port-scan traffic (and any provider rate-limits or
blocks it attracts) egress from this box, not the main scanner. The vibe-sec app
calls it via its utils/naabu.py client:
POST /naabu {ip, top_ports} -> {"data": [{ip, port, protocol}, ...]}.

Run locally:  uvicorn main:app --host 0.0.0.0 --port 6600
Or:           docker compose up -d
"""

import asyncio
import json

from fastapi import FastAPI
from pydantic import BaseModel

SCAN_TIMEOUT = 600  # seconds; whole-scan ceiling

app = FastAPI(title="vibe-sec port-scan service")


class ScanRequest(BaseModel):
    ip: str
    top_ports: int = 1000


async def _naabu(ip: str, top_ports: int) -> list[dict]:
    """Run naabu against a single IP and return parsed open-port results."""
    cmd = [
        "naabu",
        "-host", ip,
        "-top-ports", str(top_ports),
        "-json",
        "-silent",
        "-disable-update-check",
    ]

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=SCAN_TIMEOUT)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return []

    results: list[dict] = []
    for line in stdout.decode(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        port = row.get("port")
        if not port:
            continue
        results.append({
            "ip": row.get("ip") or row.get("host") or ip,
            "port": port,
            "protocol": row.get("protocol", "tcp"),
        })
    return results


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@app.post("/naabu")
async def scan(req: ScanRequest) -> dict:
    data = await _naabu(req.ip, req.top_ports)
    return {"data": data}
