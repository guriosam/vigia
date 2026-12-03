"""Consulta o registro do npm para descobrir qual versão do pacote pai traz a dependência corrigida.

Critério conservador: uma versão do pai "corrige" se o intervalo que ela declara para o próximo pacote
do caminho tem como *versão mínima* algo que já está corrigido (ou se ela deixou de depender dele).
Assim a recomendação vale para qualquer resolução que o npm faça.
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from . import osv

REGISTRY = "https://registry.npmjs.org"
MAX_DEPTH = 3
_mem: dict[str, dict | None] = {}


def _version_key(v: str):
    from .scanner import version_key
    return version_key(v)


def packument(name: str, use_cache: bool = True) -> dict | None:
    if name in _mem:
        return _mem[name]
    path = osv.CACHE_DIR / "npm" / (name.replace("/", "__") + ".json")
    data = None
    if use_cache and path.exists() and time.time() - path.stat().st_mtime < osv.CACHE_TTL:
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError:
            data = None
    if data is None:
        import urllib.request
        url = f"{REGISTRY}/{urllib.parse.quote(name, safe='@')}"
        req = urllib.request.Request(url, headers={"Accept": "application/vnd.npm.install-v1+json",
                                                   "User-Agent": "vigia"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                full = json.load(resp)
            data = {"versions": {v: {"dependencies": info.get("dependencies", {}),
                                     "deprecated": bool(info.get("deprecated"))}
                                 for v, info in full.get("versions", {}).items()}}
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data))
        except Exception:  # noqa: BLE001 — sem rede/registro: só não sugere o pai
            data = None
    _mem[name] = data
    return data


def range_floor(rng: str) -> str | None:
    """Menor versão aceita por um intervalo semver do npm (None se não der para saber)."""
    rng = rng.strip()
    if not rng or rng.startswith(("npm:", "git", "http", "file:", "link:", "workspace:")) or "/" in rng:
        return None
    floors = []
    for alt in rng.split("||"):
        alt = alt.strip()
        if alt in ("", "*", "x", "latest"):
            floors.append("0.0.0")
            continue
        first = alt.split()[0]
        if first.startswith("<"):
            floors.append("0.0.0")
            continue
        m = re.search(r"\d+(?:\.(?:\d+|x|\*))*(?:-[0-9A-Za-z.-]+)?", alt)
        if not m:
            return None
        v = re.sub(r"\.(x|\*)", ".0", m.group(0))
        if first.startswith(">") and not first.startswith(">="):
            v += ".0.1"  # ">1.2.3": estritamente maior — aproximação
        floors.append(v)
    return min(floors, key=_version_key)


def _fixes(name: str, version: str, chain: list[str], target: str, fix: str, depth: int) -> bool:
    """name@version leva (pelo menor intervalo possível) a target >= fix?"""
    meta = packument(name)
    if not meta or version not in meta["versions"]:
        return False
    deps = meta["versions"][version]["dependencies"]
    nxt = chain[0] if chain else target
    if nxt not in deps:
        return True  # deixou de depender do pacote
    floor = range_floor(deps[nxt])
    if floor is None:
        return False
    if not chain:
        return _version_key(floor) >= _version_key(fix)
    if depth >= MAX_DEPTH:
        return False
    return _fixes(nxt, floor, chain[1:], target, fix, depth + 1)


def parent_upgrade(via: tuple[str, ...], target: str, fix: str) -> tuple[str, str, str] | None:
    """Para o caminho `via` (direta primeiro), devolve (pacote_direto, versão_atual, versão_que_corrige)."""
    if not via or len(via) > MAX_DEPTH:
        return None
    parts = [v.rsplit("@", 1) for v in via]
    top, current = parts[0]
    chain = [p[0] for p in parts[1:]]
    meta = packument(top)
    if not meta:
        return None
    candidates = sorted((v for v, info in meta["versions"].items()
                         if "-" not in v and not info["deprecated"]
                         and _version_key(v) > _version_key(current)), key=_version_key)
    for v in candidates:
        if _fixes(top, v, chain, target, fix, 1):
            return top, current, v
    return None


def parent_upgrades(requests: list[tuple[tuple[str, ...], str, str]]) -> dict:
    """Resolve vários pedidos (via, alvo, versão corrigida) em paralelo, pré-carregando os packuments."""
    names = {v.rsplit("@", 1)[0] for via, _, _ in requests for v in via}
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(packument, names))
    return {req: parent_upgrade(*req) for req in requests}
