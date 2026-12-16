"""Port-scan service — thin HTTP wrappers around ProjectDiscovery naabu and ffuf.

Runs on a dedicated server so port-scan and fuzz traffic (and any provider
rate-limits or blocks it attracts) egress from this box, not the main scanner.
The vibe-sec app calls it via its utils/naabu.py and utils/ffuf.py clients:
POST /naabu {ip, top_ports} -> {"data": [{ip, port, protocol}, ...]}.
POST /ffuf {url, techs} -> {"via": ..., "hits": [{path, status, ...}, ...]}.

Run locally:  uvicorn main:app --host 0.0.0.0 --port 6600
Or:           docker compose up -d
"""

import os
import re
import json
import random
import asyncio
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

SCAN_TIMEOUT = 600  # seconds; whole-scan ceiling

# ffuf goes through the middleware's forward proxy (WAF/ban handling, proxy
# retries); when the middleware is down, through a raw proxy from MW_PROXIES.
# Never direct from this box.
MIDDLEWARE_PROXY = os.environ.get("MIDDLEWARE_PROXY", "http://middleware:8081")
MIDDLEWARE_HEALTH = os.environ.get("MIDDLEWARE_HEALTH", "http://middleware:8080/health")
WORDLISTS = Path(__file__).parent / "wordlists"
FUZZ_TIMEOUT = 900  # seconds (~6.5k base paths at 10 req/s); ffuf -maxtime, results so far are kept
CATCH_ALL = 10      # more hits than this with one status/words/lines = soft-404, dropped
MAX_HITS = 100
SNIPPET = 150
USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")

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


class FuzzRequest(BaseModel):
    url: str               # base URL, e.g. https://app.example.com or http://1.2.3.4:8080
    techs: list[str] = []  # wordlists/<tech>.txt to add to base; unknown names ignored


def _proxy() -> tuple[str, str]:
    """(label, proxy URL): the middleware when its health check answers, else a
    random MW_PROXIES entry. 503 when neither is available — never direct."""
    try:
        urllib.request.urlopen(MIDDLEWARE_HEALTH, timeout=3)
        return "middleware", MIDDLEWARE_PROXY
    except OSError:
        proxies = os.environ.get("MW_PROXIES", "").split()
        if not proxies:
            raise HTTPException(503, "middleware down and MW_PROXIES empty")
        return "proxy", random.choice(proxies)


def _snippet(path: Path) -> str:
    """Page title, else the first SNIPPET chars of the body, from ffuf's -od file
    (request, a marker line, then the raw response)."""
    try:
        raw = path.read_text(errors="replace")
    except OSError:
        return ""
    response = raw.split("Response ↓ ----", 1)[-1]
    body = re.split(r"\r?\n\r?\n", response.strip(), maxsplit=1)[-1]
    title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    text = title.group(1) if title else body
    return " ".join(text.split())[:SNIPPET]


async def _ffuf(url: str, techs: list[str]) -> dict:
    """Fuzz paths under url with base + the techs' wordlists. Hits are filtered
    for soft-404s (catch-all shapes), capped at MAX_HITS."""
    if urlparse(url).scheme not in ("http", "https") or not urlparse(url).hostname:
        raise HTTPException(400, "url must be http(s)://host[:port]")
    lists = [WORDLISTS / "base.txt"] + [WORDLISTS / f"{t}.txt" for t in techs
                                        if re.fullmatch(r"[a-z0-9-]+", t) and (WORDLISTS / f"{t}.txt").exists()]
    words = dict.fromkeys(w for p in lists for w in p.read_text().split())
    via, proxy = await asyncio.to_thread(_proxy)

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "words.txt").write_text("\n".join(words) + "\n")
        cmd = [
            "ffuf", "-u", url.rstrip("/") + "/FUZZ", "-w", str(tmp / "words.txt"),
            # No -ac: its calibration probes go through rotating proxies and WAFs,
            # so the learned filter (and the hits) change from run to run.
            "-mc", "all", "-fc", "404",
            "-t", "10", "-rate", "10", "-timeout", "15", "-maxtime", str(FUZZ_TIMEOUT),
            "-x", proxy, "-H", f"User-Agent: {USER_AGENT}",
            "-o", str(tmp / "out.json"), "-of", "json", "-od", str(tmp / "od"),
            "-noninteractive", "-s",
        ]
        if via == "middleware":
            # One retry per path: the middleware already moves to a proxy on a
            # block. A page still blocked after that (X-Mw-Blocked) is not a hit.
            cmd += ["-H", "X-Mw-Retries: 1", "-H", "X-Mw-Timeout: 10", "-fr", "X-Mw-Blocked"]
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
        try:
            _, err = await asyncio.wait_for(proc.communicate(), timeout=FUZZ_TIMEOUT + 60)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            err = b""
        try:
            results = json.loads((tmp / "out.json").read_text())["results"]
        except (OSError, ValueError, KeyError):
            raise HTTPException(502, f"ffuf failed: {err.decode(errors='replace')[-300:]}")

        shapes: dict[tuple, int] = {}
        for r in results:
            key = (r["status"], r["words"], r["lines"])
            shapes[key] = shapes.get(key, 0) + 1
        hits = []
        for r in sorted(results, key=lambda r: (r["status"], r["input"]["FUZZ"])):
            if shapes[(r["status"], r["words"], r["lines"])] > CATCH_ALL:
                continue
            hits.append({
                "path": "/" + r["input"]["FUZZ"],
                "status": r["status"],
                "length": r["length"],
                "content_type": r.get("content-type", ""),
                "redirect": r.get("redirectlocation", ""),
                "snippet": _snippet(tmp / "od" / r.get("resultfile", "")),
            })
    return {"via": via, "words": len(words), "hits": hits[:MAX_HITS], "dropped": len(results) - len(hits)}


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@app.post("/naabu")
async def scan(req: ScanRequest) -> dict:
    data = await _naabu(req.ip, req.top_ports)
    return {"data": data}


@app.post("/ffuf")
async def fuzz(req: FuzzRequest) -> dict:
    return await _ffuf(req.url, req.techs)
