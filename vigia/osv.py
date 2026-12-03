"""Cliente da API pública do OSV.dev (https://google.github.io/osv.dev/api/)."""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__
from .parsers import Dependency

API = "https://api.osv.dev/v1"
BATCH = 1000
CACHE_DIR = Path(os.environ.get("VIGIA_CACHE", Path.home() / ".cache" / "vigia"))
CACHE_TTL = 24 * 3600


class OSVError(RuntimeError):
    pass


def _request(url: str, payload: dict | None = None, retries: int = 3) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": f"vigia/{__version__}"})
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return {}
            if e.code < 500 and e.code != 429 or attempt == retries - 1:
                raise OSVError(f"OSV respondeu HTTP {e.code} para {url}") from e
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt == retries - 1:
                raise OSVError(f"Falha de rede ao acessar o OSV: {e}") from e
        time.sleep(1.5 * (attempt + 1))
    return {}


def query_batch(deps: list[Dependency]) -> list[list[str]]:
    """Para cada dependência, devolve a lista de IDs de vulnerabilidades."""
    out: list[list[str]] = []
    for start in range(0, len(deps), BATCH):
        chunk = deps[start:start + BATCH]
        queries = [{"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
                   for d in chunk]
        results = _request(f"{API}/querybatch", {"queries": queries}).get("results", [])
        for q, res in zip(queries, results):
            ids = [v["id"] for v in res.get("vulns", [])]
            token = res.get("next_page_token")
            while token:  # paginação (raro: pacote com muitas vulnerabilidades)
                page = _request(f"{API}/query", {**q, "page_token": token})
                ids += [v["id"] for v in page.get("vulns", [])]
                token = page.get("next_page_token")
            out.append(ids)
    return out


def _cache_path(vuln_id: str) -> Path:
    return CACHE_DIR / f"{vuln_id.replace('/', '_')}.json"


def get_vuln(vuln_id: str, use_cache: bool = True) -> dict:
    path = _cache_path(vuln_id)
    if use_cache and path.exists() and time.time() - path.stat().st_mtime < CACHE_TTL:
        try:
            return json.loads(path.read_text())
        except json.JSONDecodeError:
            pass
    data = _request(f"{API}/vulns/{vuln_id}")
    if data:
        try:
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data))
        except OSError:
            pass
    return data


def get_vulns(ids: set[str], use_cache: bool = True) -> dict[str, dict]:
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = pool.map(lambda i: (i, get_vuln(i, use_cache)), sorted(ids))
        return {i: v for i, v in results if v}
