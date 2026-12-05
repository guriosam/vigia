"""Orquestra a análise: encontra manifestos, resolve dependências, consulta o OSV e monta os achados."""
from __future__ import annotations

import dataclasses
import os
import datetime as dt
import re
from dataclasses import dataclass, field
from pathlib import Path

from concurrent.futures import ThreadPoolExecutor

from . import npm_registry, osv, pyresolve
from .parsers import (Dependency, find_files, find_manifests, missing_lockfile_hints, parse_requirements,
                      parser_for)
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
    severity_source: str = "—"


@dataclass
class Remediation:
    dep: Dependency
    upgrade_to: str | None
    fixes: list[Finding]
    # transitivas do npm: (pacote direto, versão atual, versão que corrige, IDs cobertos, total)
    parent_upgrade: tuple[str, str, str, tuple[str, ...], int] | None = None


@dataclass
class ScanResult:
    root: Path
    manifests: list[Path]
    dependencies: list[Dependency]
    findings: list[Finding]
    ignored: list[Finding]
    hints: list[str]
    errors: list[str]
    parent_fixes: dict = field(default_factory=dict)
    environments: list[str] = field(default_factory=list)  # ambientes Python lidos com --python-env
    baseline: str | None = None                             # commit comparado (--baseline-ref)
    preexisting: list[Finding] = field(default_factory=list)  # já estavam no baseline: não contam

    @property
    def remediations(self) -> list[Remediation]:
        groups: dict[Dependency, list[Finding]] = {}
        for f in self.findings:
            groups.setdefault(f.dep, []).append(f)
        out = []
        for dep, fs in groups.items():
            fixes = [f.recommended_fix for f in fs if f.recommended_fix]
            target = max(fixes, key=version_key) if fixes else None
            out.append(Remediation(dep, target, fs, self.parent_fixes.get(dep)))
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


def _rel(p: Path, base: Path) -> str:
    """Caminho relativo ao diretório atual (raiz do repo no CI) quando possível."""
    absolute = Path(os.path.abspath(p))  # sem resolver links: um venv/bin/python é um link para outro Python
    for cand in (absolute, p.resolve()):
        for b in (Path.cwd(), base):
            try:
                return str(cand.relative_to(b))
            except ValueError:
                pass
    return str(absolute)


_PY_LOCKS = ("poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock")


def _python_without_lock(target: Path) -> tuple[list[Path], list[str]]:
    """pyproject.toml PEP 621 sem lockfile nem requirements ao lado (para resolver), e dicas para o resto."""
    out, hints = [], []
    for pp in find_files(target, lambda p: p.name == "pyproject.toml"):
        d = pp.parent
        if any((d / n).exists() for n in _PY_LOCKS) or any(d.glob("requirements*.txt")):
            continue
        if pyresolve.pep621_dependencies(pp):
            out.append(pp)
        elif "[tool.poetry" in pp.read_text(encoding="utf-8", errors="replace"):
            hints.append(f"{_rel(pp, target)}: projeto Poetry sem poetry.lock — rode `poetry lock` para que as "
                         "dependências sejam analisadas.")
    return out, hints


def _resolve_python(jobs: list[tuple[Path, str]], resolver: str | None, use_cache: bool, progress):
    """Resolve requirements*.txt / pyproject.toml com o pip. Em falha, cai para as versões fixadas (==)."""
    deps: list[Dependency] = []
    hints: list[str] = []
    resolved_open: dict[str, list[str]] = {}
    try:
        python = pyresolve.resolver_python(resolver)
        pyver = pyresolve.check_resolver(python)
        global_error = None
    except pyresolve.ResolveError as e:
        python, pyver, global_error = None, None, str(e)
    if pyver:
        progress(f"Resolvendo dependências de {len(jobs)} arquivo(s) Python com o pip (Python {pyver})…")

    def one(job):
        path, rel = job
        if global_error:
            raise pyresolve.ResolveError(global_error)
        if path.name == "pyproject.toml":
            return pyresolve.resolve_pyproject(path, rel, python, use_cache), [], []
        return pyresolve.resolve_requirements(path, rel, python, use_cache)

    def safe(job):
        try:
            return job, one(job), None
        except Exception as e:  # noqa: BLE001 — qualquer falha vira fallback com aviso
            return job, None, f"{e}" if isinstance(e, pyresolve.ResolveError) else f"{e.__class__.__name__}: {e}"

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(safe, jobs))
    if global_error:
        hints.append(f"⚠ Não foi possível usar o pip para resolver as dependências Python ({global_error}). "
                     f"{len(jobs)} arquivo(s) analisados só com as versões fixadas com ==, sem as transitivas.")
    with_constraints = []
    for (path, rel), got, err in results:
        is_req = path.name != "pyproject.toml"
        used: list[str] = []
        if got is not None:
            got, dropped, used = got
            avail = pyresolve.sibling_constraints(path) if is_req else []
            if avail and not used:
                hints.append(f"⚠ {rel}: conflita com {', '.join(c.name for c in avail)}; resolvido sem ele. "
                             "Se o build instala com -c, as versões da imagem podem ser outras.")
            if dropped:
                hints.append(f"⚠ {rel}: o pip não encontrou {', '.join(dropped)} (índice privado ou nome errado?); "
                             "esses pacotes e as dependências deles ficaram fora da análise.")
        loose = pyresolve.unpinned(path) if is_req else pyresolve.unpinned_specs(
            pyresolve.pep621_dependencies(path) or [])
        if got is not None and used:
            # o que o constraints fixa não depende do dia em que o pip roda
            with_constraints.append(f"{rel} (-c {', '.join(used)})")
            fixed = pyresolve.constrained_names([path.parent / c for c in used])
            loose = [n for n in loose if n not in fixed]
        if got is not None:
            deps += got
            if loose:
                resolved_open[rel] = loose
            continue
        pinned = [dataclasses.replace(d, source=rel) for d in parse_requirements(path)] if is_req else []
        deps += pinned
        if global_error:
            if loose and is_req:
                hints.append(f"⚠ {rel}: sem versão fixa (não analisados): {', '.join(loose[:8])}"
                             f"{'…' if len(loose) > 8 else ''}.")
            elif not is_req:
                hints.append(f"⚠ {rel}: dependências não analisadas.")
            continue
        msg = f"⚠ {rel}: não foi possível resolver as dependências com o pip ({err}). "
        msg += (f"Analisadas só as {len(pinned)} versões fixadas com ==, sem as transitivas"
                if is_req else "Dependências não analisadas")
        if loose and is_req:
            msg += f"; sem versão fixa: {', '.join(loose[:8])}{'…' if len(loose) > 8 else ''}"
        hints.append(msg + ".")
    if with_constraints:
        hints.append("Resolvidos com o constraints da mesma pasta, como no `pip install -r ... -c ...`: "
                     + ", ".join(with_constraints) + ".")
    if resolved_open:
        total = sum(len(v) for v in resolved_open.values())
        hints.append(f"{len(resolved_open)} arquivo(s) Python têm {total} pacote(s) sem versão fixa: analisadas as "
                     f"versões que o pip instalaria hoje (Python {pyver}), com as transitivas. Um ambiente já "
                     "instalado pode ter outras — use --python-env para analisá-lo, ou fixe versões/gere lockfile.")
    return deps, hints


def scan(target: Path, include_dev: bool = False, use_cache: bool = True,
         ignore_file: Path | None = None, progress=lambda msg: None,
         parent_upgrades: bool = True, resolve_python: bool = True, resolver: str | None = None,
         python_envs: list[Path] | tuple = ()) -> ScanResult:
    target = target.resolve()
    base = target if target.is_dir() else target.parent
    manifests = find_manifests(target)
    errors: list[str] = []
    deps: list[Dependency] = []
    py_jobs: list[tuple[Path, str]] = []
    pre_hints: list[str] = []
    for m in manifests:
        rel = _rel(m, base)
        fn = parser_for(m)
        if resolve_python and fn is parse_requirements:
            py_jobs.append((m, rel))
            continue
        try:
            parsed = fn(m)
        except Exception as e:  # noqa: BLE001 — um arquivo ruim não deve derrubar a análise
            errors.append(f"{rel}: não foi possível ler ({e.__class__.__name__}: {e})")
            continue
        deps += [dataclasses.replace(d, source=rel) for d in parsed]
    if resolve_python:
        pyprojects, pp_hints = _python_without_lock(target)
        pre_hints += pp_hints
        manifests = manifests + pyprojects
        py_jobs += [(pp, _rel(pp, base)) for pp in pyprojects]
    if py_jobs:
        got, py_hints = _resolve_python(py_jobs, resolver, use_cache, progress)
        deps += got
        pre_hints += py_hints

    environments = []
    for env in python_envs:
        label = _rel(Path(env), base)
        progress(f"Lendo pacotes instalados em {label}…")
        deps += pyresolve.environment_dependencies(Path(env), label)  # erro aqui é fatal: foi pedido explicitamente
        environments.append(label)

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
            sev, score, src = assess(primary)
            equivalents = group + [alias_records[a] for v in group for a in v.get("aliases", [])
                                   if a in alias_records]
            for other in equivalents:  # completa severidade com registros equivalentes
                if sev != "unknown" and score is not None:
                    break
                s2, sc2, src2 = assess(other)
                if sev == "unknown" and s2 != "unknown":
                    sev, src = s2, src2
                score = sc2 if score is None else score
            aliases = sorted({a for v in group for a in (v["id"], *v.get("aliases", []))} - {primary["id"]})
            fixed = sorted({f for v in group for f in _fixed_versions(dep, v)}, key=version_key)
            cwes = sorted({c for v in group for c in (v.get("database_specific") or {}).get("cwe_ids", [])})
            summary = primary.get("summary") or next((v.get("summary") for v in group if v.get("summary")), "") \
                or (primary.get("details") or "").strip().split("\n")[0][:160]
            f = Finding(dep, primary["id"], aliases, summary, sev, score, fixed,
                        _recommend(dep.version, fixed), _url(primary["id"], aliases), cwes, src)
            (ignored if _is_ignored(f, ignores) else findings).append(f)

    findings.sort(key=lambda f: (-RANK[f.severity], -(f.score or 0), f.dep.name))
    result = ScanResult(target, manifests, unique, findings, ignored, [], errors, environments=environments)

    if parent_upgrades:
        # Para cada transitiva do npm, tenta da correção mais alta para a mais baixa: a primeira versão
        # alvo que algum upgrade do pai alcança é a que cobre mais vulnerabilidades.
        wanted: dict[Dependency, list[str]] = {}
        for r in result.remediations:
            if r.dep.ecosystem == "npm" and r.dep.via:
                fixes = sorted({f.recommended_fix for f in r.fixes if f.recommended_fix},
                               key=version_key, reverse=True)
                if fixes:
                    wanted[r.dep] = fixes
        if wanted:
            progress(f"Procurando versões dos pacotes pai que corrigem {len(wanted)} dependências transitivas…")
            reqs = list({(d.via, d.name, v) for d, vs in wanted.items() for v in vs})
            answers = npm_registry.parent_upgrades(reqs)
            for dep, versions in wanted.items():
                options = [(v, ans) for v in versions if (ans := answers.get((dep.via, dep.name, v)))]
                if not options:
                    continue
                cur_major = version_key(dep.via[0].rsplit("@", 1)[1])[0]
                # prefere não trocar a major do pacote direto; se não houver jeito, aceita a troca
                same = [o for o in options if version_key(o[1][2])[0] == cur_major]
                fixed_to, (top, cur, parent_v) = (same or options)[0]
                fs = [f for f in result.findings if f.dep == dep]
                covered = tuple(f.id for f in fs if f.recommended_fix
                                and version_key(f.recommended_fix) <= version_key(fixed_to))
                result.parent_fixes[dep] = (top, cur, parent_v, covered, len(fs))

    hints = pre_hints + missing_lockfile_hints(target, manifests)
    if not include_dev and len(all_deps) != len(deps):
        hints.append(f"{len(all_deps) - len(deps)} dependências de desenvolvimento ignoradas (use --dev para incluir).")
    result.hints = hints
    return result


@dataclass
class PlanItem:
    """Uma ação no manifesto: atualizar uma dependência direta (ou fixar uma transitiva)."""
    ecosystem: str
    source: str
    package: str
    current: str
    target: str | None
    findings: list[Finding]
    via_transitive: set[str] = field(default_factory=set)  # transitivas corrigidas junto

    @property
    def major_bump(self) -> bool:
        if not self.target:
            return False
        cur, tgt = version_key(self.current), version_key(self.target)
        return bool(cur and tgt) and tgt[0] != cur[0]


def upgrade_plan(result: ScanResult) -> tuple[list[PlanItem], list[Remediation]]:
    """Devolve (ações de upgrade, transitivas que só se resolvem com override/pin)."""
    items: dict[tuple, PlanItem] = {}
    leftovers: list[Remediation] = []

    def item(dep_eco, source, name, version) -> PlanItem:
        key = (dep_eco, source, name, version)
        if key not in items:
            items[key] = PlanItem(dep_eco, source, name, version, None, [])
        return items[key]

    def bump(it: PlanItem, v: str | None) -> None:
        if v and (it.target is None or version_key(v) > version_key(it.target)):
            it.target = v

    for r in result.remediations:
        d = r.dep
        if not d.via:  # direta (ou sem informação de caminho)
            it = item(d.ecosystem, d.source, d.name, d.version)
            bump(it, r.upgrade_to)
            it.findings += r.fixes
            continue
        if r.parent_upgrade:
            top, cur, v, covered_ids, _ = r.parent_upgrade
            it = item(d.ecosystem, d.source, top, cur)
            bump(it, v)
            covered = [f for f in r.fixes if f.id in covered_ids]
            it.findings += covered
            it.via_transitive.add(f"{d.name}@{d.version}")
            rest = [f for f in r.fixes if f not in covered]
            if rest:
                leftovers.append(Remediation(d, r.upgrade_to, rest))
        else:
            leftovers.append(r)

    plan = sorted(items.values(), key=lambda i: (-max(RANK[f.severity] for f in i.findings),
                                                  -len(i.findings), i.package))
    return plan, leftovers


def apply_baseline(result: ScanResult, target: Path, ref: str, progress=lambda m: None, **scan_kwargs) -> None:
    """Deixa em `result.findings` só o que não existia em `ref` (merge-base com HEAD), como o PR check do Snyk.

    O baseline é extraído com `git archive` numa pasta temporária (não mexe no repositório nem cria
    worktree) e analisado com as mesmas opções. A mesma falha (id) no mesmo pacote e no mesmo arquivo de
    dependências é a mesma, ainda que a versão tenha mudado: subir de versão sem sair da faixa vulnerável
    não corrige nada. Erro de git vira ResolveError; quem chama decide se segue sem baseline.
    """
    import subprocess
    import tarfile
    import tempfile
    from collections import Counter

    from .code import SemgrepError, resolve_baseline

    target = target.resolve()
    repo = target if target.is_dir() else target.parent
    try:
        commit, root = resolve_baseline(repo, ref)
    except SemgrepError as e:
        raise pyresolve.ResolveError(str(e)) from None
    rel = target.relative_to(root.resolve())
    progress(f"Comparando com {commit[:10]} ({ref}): só contam as vulnerabilidades que não existiam lá.")
    with tempfile.TemporaryDirectory(prefix="vigia-base-") as tmp:
        proc = subprocess.Popen(["git", "-C", str(root), "archive", "--format=tar", commit, "--", str(rel)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as tar:
                tar.extractall(tmp, filter="data")
        except tarfile.TarError:
            pass  # caminho que não existe no baseline: tudo é novo
        err = proc.stderr.read().decode(errors="replace").strip() if proc.stderr else ""
        if proc.wait() != 0 and "did not match any files" not in err and "pathspec" not in err:
            raise pyresolve.ResolveError(f"git archive {commit[:10]} falhou: {err[:300]}")
        base_target = Path(tmp) / rel
        base_findings = scan(base_target, **scan_kwargs).findings if base_target.exists() else []
        # O arquivo de origem sai relativo ao diretório atual quando dá (raiz do repo no CI) e, se não, ao
        # alvo; o baseline fica numa pasta temporária. Compara pelo caminho relativo ao alvo dos dois lados.
        bdir = base_target if base_target.is_dir() else base_target.parent
        left = Counter((f.id, f.dep.name.lower(), _key_source(f.dep.source, bdir)) for f in base_findings)
    tdir = target if target.is_dir() else target.parent
    new, old = [], []
    for f in result.findings:
        k = (f.id, f.dep.name.lower(), _key_source(f.dep.source, tdir))
        if left[k] > 0:
            left[k] -= 1
            old.append(f)
        else:
            new.append(f)
    result.findings, result.preexisting, result.baseline = new, old, commit


def _key_source(source: str, root: Path) -> str:
    """`source` relativo a `root` (para casar PR e baseline); o original se não for um arquivo dali."""
    p = Path(source)
    for cand in ([p] if p.is_absolute() else [Path.cwd() / p, root / p]):
        try:
            if cand.exists():
                return str(cand.resolve().relative_to(root.resolve()))
        except (ValueError, OSError):
            pass
    return source
