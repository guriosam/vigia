"""Orquestra a análise: encontra manifestos, resolve dependências, consulta o OSV e monta os achados."""
from __future__ import annotations

import dataclasses
import datetime as dt
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import osv
from .parsers import Dependency, find_manifests, missing_lockfile_hints, parser_for
from .severity import RANK, assess


@dataclass
class Finding:
    dep: Dependency
    id: str
    aliases: list[str]
    summary: str
    severity: str
    score: float | None
    fixed_in: list[str]
    recommended_fix: str | None
    url: str
    cwes: list[str] = field(default_factory=list)


@dataclass
class Remediation:
    dep: Dependency
    upgrade_to: str | None
    fixes: list[Finding]


@dataclass
class ScanResult:
    root: Path
    manifests: list[Path]
    dependencies: list[Dependency]
    findings: list[Finding]
    ignored: list[Finding]
    hints: list[str]
    errors: list[str]

    @property
    def remediations(self) -> list[Remediation]:
        groups: dict[Dependency, list[Finding]] = {}
        for f in self.findings:
            groups.setdefault(f.dep, []).append(f)
        out = []
        for dep, fs in groups.items():
            fixes = [f.recommended_fix for f in fs if f.recommended_fix]
            target = max(fixes, key=version_key) if fixes else None
            out.append(Remediation(dep, target, fs))
        out.sort(key=lambda r: (-max(RANK[f.severity] for f in r.fixes), -len(r.fixes), r.dep.name))
        return out


def version_key(v: str):
    key = []
    for tok in re.findall(r"\d+|[A-Za-z]+", v):
        key.append((1, int(tok), "") if tok.isdigit() else (0, 0, tok.lower()))
    key.append((0.5, 0, ""))  # "1.0" > "1.0rc1"; "1.0" < "1.0.1"
    return key


def _same_package(dep: Dependency, pkg: dict) -> bool:
    if pkg.get("ecosystem", "").split(":")[0] != dep.ecosystem:
        return False
    a, b = pkg.get("name", ""), dep.name
    if dep.ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", a).lower() == b
    return a.lower() == b.lower()


def _fixed_versions(dep: Dependency, vuln: dict) -> list[str]:
    fixed = set()
    affected = [a for a in vuln.get("affected", []) if _same_package(dep, a.get("package", {}))]
    for aff in affected or vuln.get("affected", []):
        for rng in aff.get("ranges", []):
            if rng.get("type") == "GIT":
                continue
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    fixed.add(ev["fixed"])
    return sorted(fixed, key=version_key)


def _recommend(current: str, fixed: list[str]) -> str | None:
    cur = version_key(current)
    newer = [f for f in fixed if version_key(f) > cur]
    return newer[0] if newer else None


def _url(vuln_id: str, aliases: list[str]) -> str:
    ghsa = next((a for a in [vuln_id, *aliases] if a.startswith("GHSA-")), None)
    if ghsa:
        return f"https://github.com/advisories/{ghsa}"
    return f"https://osv.dev/vulnerability/{vuln_id}"


def _pick_primary(group: list[dict]) -> dict:
    for prefix in ("GHSA-", "PYSEC-", "RUSTSEC-", "GO-"):
        for v in group:
            if v["id"].startswith(prefix):
                return v
    return group[0]


def _dedupe(vulns: list[dict]) -> list[list[dict]]:
    """Agrupa registros que descrevem a mesma falha (ex.: PYSEC-x e GHSA-y com alias em comum)."""
    groups: list[tuple[set[str], list[dict]]] = []
    for v in vulns:
        keys = {v["id"], *v.get("aliases", [])}
        merged = [g for g in groups if g[0] & keys]
        new_keys, new_list = set(keys), [v]
        for g in merged:
            groups.remove(g)
            new_keys |= g[0]
            new_list += g[1]
        groups.append((new_keys, new_list))
    return [g[1] for g in groups]


def load_ignores(path: Path) -> dict[str, dt.date | None]:
    ignores: dict[str, dt.date | None] = {}
    if not path.exists():
        return ignores
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if not line:
            continue
        parts = line.split()
        until = None
        if len(parts) >= 3 and parts[1] in ("until", "ate", "até"):
            try:
                until = dt.date.fromisoformat(parts[2])
            except ValueError:
                pass
        ignores[parts[0]] = until
    return ignores


def _is_ignored(f: Finding, ignores: dict[str, dt.date | None]) -> bool:
    today = dt.date.today()
    for key in (f.id, *f.aliases):
        if key in ignores and (ignores[key] is None or ignores[key] >= today):
            return True
    return False


def scan(target: Path, include_dev: bool = False, use_cache: bool = True,
         ignore_file: Path | None = None, progress=lambda msg: None) -> ScanResult:
    target = target.resolve()
    base = target if target.is_dir() else target.parent
    manifests = find_manifests(target)
    errors: list[str] = []
    deps: list[Dependency] = []
    for m in manifests:
        try:  # caminhos relativos ao diretório atual (raiz do repo no CI) quando possível
            rel = str(m.relative_to(Path.cwd()))
        except ValueError:
            rel = str(m.relative_to(base))
        try:
            parsed = parser_for(m)(m)
        except Exception as e:  # noqa: BLE001 — um arquivo ruim não deve derrubar a análise
            errors.append(f"{rel}: não foi possível ler ({e.__class__.__name__}: {e})")
            continue
        deps += [dataclasses.replace(d, source=rel) for d in parsed]

    all_deps = deps
    deps = [d for d in deps if include_dev or not d.dev]
    unique = list(dict.fromkeys(deps))
    query_keys = list(dict.fromkeys((d.name, d.version, d.ecosystem) for d in unique))
    progress(f"Consultando {len(query_keys)} pacotes no OSV.dev…")
    ids_by_key: dict[tuple, list[str]] = {}
    if query_keys:
        probe = [Dependency(n, v, e, "") for n, v, e in query_keys]
        for key, ids in zip(query_keys, osv.query_batch(probe)):
            ids_by_key[key] = ids
    all_ids = {i for ids in ids_by_key.values() for i in ids}
    progress(f"Baixando detalhes de {len(all_ids)} vulnerabilidades…")
    vulns = osv.get_vulns(all_ids, use_cache) if all_ids else {}
    # Registros sem severidade (ex.: GO-*, PYSEC-*): busca o advisory GHSA equivalente para completar.
    extra = {a for v in vulns.values() if assess(v)[0] == "unknown"
             for a in v.get("aliases", []) if a.startswith("GHSA-") and a not in vulns}
    if extra:
        progress(f"Completando severidade de {len(extra)} registros…")
        alias_records = osv.get_vulns(extra, use_cache)
    else:
        alias_records = {}

    ignores = load_ignores(ignore_file or (base / ".vigiaignore"))
    findings, ignored = [], []
    for dep in unique:
        records = [vulns[i] for i in ids_by_key.get((dep.name, dep.version, dep.ecosystem), []) if i in vulns]
        for group in _dedupe(records):
            primary = _pick_primary(group)
            sev, score = assess(primary)
            equivalents = group + [alias_records[a] for v in group for a in v.get("aliases", [])
                                   if a in alias_records]
            for other in equivalents:  # completa severidade com registros equivalentes
                if sev != "unknown" and score is not None:
                    break
                s2, sc2 = assess(other)
                sev = s2 if sev == "unknown" else sev
                score = sc2 if score is None else score
            aliases = sorted({a for v in group for a in (v["id"], *v.get("aliases", []))} - {primary["id"]})
            fixed = sorted({f for v in group for f in _fixed_versions(dep, v)}, key=version_key)
            cwes = sorted({c for v in group for c in (v.get("database_specific") or {}).get("cwe_ids", [])})
            summary = primary.get("summary") or next((v.get("summary") for v in group if v.get("summary")), "") \
                or (primary.get("details") or "").strip().split("\n")[0][:160]
            f = Finding(dep, primary["id"], aliases, summary, sev, score, fixed,
                        _recommend(dep.version, fixed), _url(primary["id"], aliases), cwes)
            (ignored if _is_ignored(f, ignores) else findings).append(f)

    findings.sort(key=lambda f: (-RANK[f.severity], -(f.score or 0), f.dep.name))
    hints = missing_lockfile_hints(target, manifests)
    if not include_dev and len(all_deps) != len(deps):
        hints.append(f"{len(all_deps) - len(deps)} dependências de desenvolvimento ignoradas (use --dev para incluir).")
    return ScanResult(target, manifests, unique, findings, ignored, hints, errors)
