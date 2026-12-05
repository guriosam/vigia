"""Dependências Python sem lockfile: resolução pelo pip e leitura de ambientes instalados.

Um `requirements.txt` com `requests>=2.33` não diz qual `requests` (nem qual `urllib3`, que vem junto) será
instalado. Duas formas de descobrir:

1. **Resolver** (padrão): `pip install --dry-run --ignore-installed --report` calcula a árvore completa, com as
   transitivas, que uma instalação limpa teria hoje, sem instalar nada. É o que um build novo da imagem receberia.
2. **Ler um ambiente instalado** (`--python-env`): as versões que estão de fato instaladas num venv ou num
   Python. É o que o Snyk faz com `requirements.txt` e o único jeito de ver versões antigas que ficaram presas
   num ambiente já existente.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

from . import osv
from .parsers import Dependency, _norm_py, _py_graph

MIN_PIP = (22, 2)  # primeira versão com --report
TIMEOUT = 600
_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_INCLUDE_RE = re.compile(r"^\s*(?:-r|--requirement|-c|--constraint)(?:\s+|=)(\S+)")
_PINNED_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*[^\s,;\\]+\s*(;.*)?$")
# Variáveis que mudam o resultado da resolução (entram na chave do cache; nunca são gravadas em texto).
_PIP_ENV = ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "PIP_CONSTRAINT", "PIP_NO_INDEX",
            "PIP_PRE", "PIP_ONLY_BINARY", "PIP_NO_BINARY")


class ResolveError(RuntimeError):
    pass


# --------------------------------------------------------------------------- interpretador usado pelo pip

def resolver_python(explicit: str | None = None) -> str:
    return explicit or os.environ.get("VIGIA_PYTHON") or sys.executable


@functools.lru_cache(maxsize=None)
def python_info(python: str) -> tuple[str, tuple[int, ...] | None]:
    """(versão do Python, versão do pip ou None) do interpretador que vai resolver."""
    script = ("import json, sys, platform\n"
              "try:\n import importlib.metadata as m; pip = m.version('pip')\n"
              "except Exception:\n pip = None\n"
              "print(json.dumps([platform.python_version(), pip]))")
    try:
        out = subprocess.run([python, "-I", "-c", script], capture_output=True, text=True, timeout=60)
        if out.returncode != 0:
            raise ResolveError(f"o Python {python} saiu com código {out.returncode}: "
                               f"{(out.stderr or out.stdout).strip()[-200:]}")
        py, pip = json.loads(out.stdout)
    except (OSError, ValueError, subprocess.TimeoutExpired) as e:
        raise ResolveError(f"não consegui executar o Python {python} ({e.__class__.__name__})") from e
    pip_v = tuple(int(x) for x in re.findall(r"\d+", pip)[:3]) if pip else None
    return py, pip_v


def check_resolver(python: str) -> str:
    """Valida o interpretador e devolve a versão do Python dele."""
    py, pip_v = python_info(python)
    if pip_v is None:
        raise ResolveError(f"o Python {python} não tem pip (use VIGIA_PYTHON para apontar outro)")
    if pip_v < MIN_PIP:
        raise ResolveError(f"pip {'.'.join(map(str, pip_v))} é antigo; precisa de 22.2+ "
                           f"(`{python} -m pip install -U pip`)")
    return py


# --------------------------------------------------------------------------- requirements.txt

def _requirement_files(path: Path, seen: set[Path] | None = None) -> list[Path]:
    """O arquivo e tudo que ele inclui com -r/-c (para a chave do cache)."""
    seen = seen if seen is not None else set()
    path = path.resolve()
    if path in seen or not path.is_file():
        return []
    seen.add(path)
    out = [path]
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if m := _INCLUDE_RE.match(line.split(" #")[0]):
            out += _requirement_files(path.parent / m.group(1), seen)
    return out


def unpinned_specs(lines) -> list[str]:
    """Nomes dos requisitos sem versão exata (==)."""
    names = []
    for raw in lines:
        line = raw.split(" #")[0].strip().rstrip("\\").strip()
        if not line or line.startswith(("#", "-")) or "://" in line or line.startswith((".", "/")):
            continue
        if not _PINNED_RE.match(line) and (m := _NAME_RE.match(line)):
            names.append(_norm_py(m.group(1)))
    return list(dict.fromkeys(names))


def unpinned(path: Path) -> list[str]:
    """Pacotes do arquivo (e dos incluídos com -r) sem versão exata (==)."""
    return unpinned_specs(line for f in _requirement_files(path)
                          for line in f.read_text(encoding="utf-8", errors="replace").splitlines())


def _cache_key(files: list[Path], python: str, extra: str = "") -> str:
    py, pip_v = python_info(python)
    h = hashlib.sha256()
    for part in (py, str(pip_v), sys.platform, platform.machine(), extra,
                 *(f"{k}={os.environ.get(k, '')}" for k in _PIP_ENV)):
        h.update(part.encode() + b"\0")
    for f in files:
        h.update(str(f).encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()[:32]


def _run_pip(args: list[str], cwd: Path, python: str, timeout: int) -> dict:
    with tempfile.TemporaryDirectory(prefix="vigia-pip-") as tmp:
        report = Path(tmp) / "report.json"
        cmd = [python, "-m", "pip", "install", "--dry-run", "--ignore-installed", "--quiet",
               "--disable-pip-version-check", "--no-input", "--progress-bar", "off",
               "--report", str(report), *args]
        env = {**os.environ, "PIP_NO_INPUT": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1",
               "PIP_REQUIRE_VIRTUALENV": "0", "PYTHONIOENCODING": "utf-8"}
        try:
            proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=env)
        except subprocess.TimeoutExpired as e:
            raise ResolveError(f"o pip passou de {timeout}s") from e
        if proc.returncode != 0 or not report.exists():
            raise ResolveError(_pip_error(proc.stderr or proc.stdout))
        return json.loads(report.read_text(encoding="utf-8"))


def _pip_error(text: str) -> str:
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    key = [ln for ln in lines if ln.startswith(("ERROR:", "error:")) or "ResolutionImpossible" in ln]
    msg = " ".join((key or lines)[-3:]) or "o pip falhou sem mensagem"
    msg = re.sub(r"https?://[^/\s:@]+:[^@\s]+@", "https://***@", msg)  # nunca mostra credencial de índice
    return msg[:400]


def deps_from_report(report: dict, source: str) -> list[Dependency]:
    """Converte o --report do pip em dependências com caminho de introdução."""
    items = []
    for it in report.get("install", []):
        info = it.get("download_info") or {}
        url = info.get("url", "")
        if "vcs_info" in info or "dir_info" in info or not url.startswith(("http://", "https://")):
            continue  # projeto local, git ou arquivo: não é uma versão publicada no PyPI
        md = it.get("metadata") or {}
        if md.get("name") and md.get("version"):
            items.append((_norm_py(md["name"]), md["version"], md.get("requires_dist") or [],
                          bool(it.get("requested"))))
    return _to_deps(items, source, direct_known=True)


def _to_deps(items, source: str, direct_known: bool) -> list[Dependency]:
    nodes: dict[str, str] = {}
    reqs: dict[str, list[str]] = {}
    requested: set[str] = set()
    for name, version, requires, req in items:
        if name in nodes:
            continue  # primeiro vence (ordem do sys.path)
        nodes[name] = version
        reqs[name] = requires
        if req:
            requested.add(name)
    edges = {n: [c for r in rs if (m := _NAME_RE.match(r)) and (c := _norm_py(m.group(1))) in nodes and c != n]
             for n, rs in reqs.items()}
    direct = requested if direct_known and requested else None
    via, roots = _py_graph(nodes, edges, direct)
    return [Dependency(n, v, "PyPI", source, direct=n in roots, via=via[n]) for n, v in nodes.items()]


def _cached(key: str, use_cache: bool, compute) -> dict:
    path = osv.CACHE_DIR / "pip" / f"{key}.json"
    if use_cache and path.exists() and time.time() - path.stat().st_mtime < osv.CACHE_TTL:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            pass
    data = compute()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")
    except OSError:
        pass
    return data


_MISSING_RE = re.compile(r"No matching distribution found for\s+([A-Za-z0-9][A-Za-z0-9._-]*)")
MAX_DROPS = 10


def _flatten(path: Path, drop: set[str], seen: set[Path] | None = None) -> list[str]:
    """Linhas do arquivo com os -r incluídos inline, caminhos locais absolutos e sem os pacotes de `drop`."""
    seen = seen if seen is not None else set()
    path = path.resolve()
    if path in seen or not path.is_file():
        return []
    seen.add(path)
    out = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split(" #")[0].strip()
        if not line or line.startswith("#"):
            continue
        if (m := _INCLUDE_RE.match(line)) and line.lstrip().startswith(("-r", "--requirement")):
            out += _flatten(path.parent / m.group(1), drop, seen)
            continue
        if m := _INCLUDE_RE.match(line):  # -c constraints: caminho absoluto
            out.append(f"-c {(path.parent / m.group(1)).resolve()}")
            continue
        if (n := _NAME_RE.match(line)) and not line.startswith("-") and _norm_py(n.group(1)) in drop:
            continue
        out.append(line)
    return out


def sibling_constraints(path: Path) -> list[Path]:
    """constraints*.txt na mesma pasta: o par `pip install -r requirements.txt -c constraints.txt`."""
    return sorted(p for p in path.parent.glob("constraints*.txt") if p.is_file())


def constrained_names(files: list[Path]) -> set[str]:
    """Pacotes com versão exata nos arquivos de constraints."""
    names = set()
    for f in files:
        for raw in f.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split(" #")[0].strip()
            if _PINNED_RE.match(line) and (m := _NAME_RE.match(line)):
                names.add(_norm_py(m.group(1)))
    return names


def resolve_requirements(path: Path, source: str, python: str | None = None, use_cache: bool = True,
                         timeout: int = TIMEOUT) -> tuple[list[Dependency], list[str], list[str]]:
    """(dependências, pacotes que o pip não encontrou, constraints aplicados).

    Um constraints*.txt ao lado do arquivo entra como -c: é assim que o Dockerfile costuma instalar, e são
    essas as versões que vão para a imagem. Se ele conflitar com o arquivo (ex.: requirements-dev.txt de
    outra época), resolve sem ele e levanta a ResolveError só se nem assim der.
    """
    python = resolver_python(python)
    check_resolver(python)
    constraints = sibling_constraints(path)
    if constraints:
        try:
            deps, dropped = _resolve_req(path, source, python, use_cache, timeout, constraints)
            return deps, dropped, [c.name for c in constraints]
        except ResolveError as e:
            if _MISSING_RE.search(str(e)) is None and "conflict" not in str(e).lower() \
                    and "ResolutionImpossible" not in str(e):
                raise
    deps, dropped = _resolve_req(path, source, python, use_cache, timeout, [])
    return deps, dropped, []


def _resolve_req(path: Path, source: str, python: str, use_cache: bool, timeout: int,
                 constraints: list[Path]) -> tuple[list[Dependency], list[str]]:
    files = _requirement_files(path) + [c.resolve() for c in constraints]
    cargs = [a for c in constraints for a in ("-c", str(c.resolve()))]

    def compute():
        dropped: list[str] = []
        args = ["-r", path.name, *cargs]
        with tempfile.TemporaryDirectory(prefix="vigia-req-") as tmp:
            while True:
                try:
                    rep = _slim(_run_pip(args, path.parent, python, timeout))
                    rep["dropped"] = dropped
                    return rep
                except ResolveError as e:
                    # pacote inexistente no índice (ex.: privado): resolve o resto e avisa
                    missing = [_norm_py(x) for x in _MISSING_RE.findall(str(e))]
                    new = [x for x in missing if x not in dropped]
                    if not new or len(dropped) >= MAX_DROPS:
                        raise
                    dropped += new
                    flat = Path(tmp) / "requirements.txt"
                    flat.write_text("\n".join(_flatten(path, set(dropped))) + "\n", encoding="utf-8")
                    args = ["-r", str(flat), *cargs]

    report = _cached(_cache_key(files, python, "req+c" if constraints else "req"), use_cache, compute)
    return deps_from_report(report, source), report.get("dropped", [])


def _slim(report: dict) -> dict:
    """Guarda no cache só o que é usado."""
    return {"install": [{"download_info": {k: v for k, v in (it.get("download_info") or {}).items()
                                           if k in ("url", "vcs_info", "dir_info")},
                         "requested": it.get("requested"),
                         "metadata": {k: (it.get("metadata") or {}).get(k)
                                      for k in ("name", "version", "requires_dist")}}
                        for it in report.get("install", [])]}


# --------------------------------------------------------------------------- pyproject.toml sem lockfile

def pep621_dependencies(pyproject: Path) -> list[str] | None:
    """`[project].dependencies` de um pyproject.toml (None se não for PEP 621 ou estiver vazio)."""
    try:
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        return None
    deps = (data.get("project") or {}).get("dependencies")
    if not isinstance(deps, list):
        return None
    return [d for d in deps if isinstance(d, str)] or None


def resolve_pyproject(pyproject: Path, source: str, python: str | None = None, use_cache: bool = True,
                      timeout: int = TIMEOUT) -> list[Dependency]:
    """Resolve só as dependências declaradas (sem construir o projeto, que pode exigir build/compilação)."""
    python = resolver_python(python)
    check_resolver(python)
    specs = pep621_dependencies(pyproject) or []
    with tempfile.TemporaryDirectory(prefix="vigia-pyproject-") as tmp:
        req = Path(tmp) / "requirements.txt"
        req.write_text("\n".join(specs) + "\n", encoding="utf-8")
        report = _cached(_cache_key([pyproject.resolve()], python, "pyproject"), use_cache,
                         lambda: _slim(_run_pip(["-r", str(req)], pyproject.parent, python, timeout)))
    return deps_from_report(report, source)


# --------------------------------------------------------------------------- ambiente instalado

_ENV_SCRIPT = """
import json, importlib.metadata as m
out = []
for d in m.distributions():
    try:
        out.append([d.metadata["Name"], d.version, d.requires or []])
    except Exception:
        pass
print(json.dumps(out))
"""


def _site_dirs(env: Path) -> list[Path]:
    if any(env.glob("*.dist-info")) or any(env.glob("*.egg-info")):
        return [env]  # já é um site-packages
    pats = ("lib/python*/site-packages", "lib64/python*/site-packages", "Lib/site-packages",
            "lib/python*/dist-packages", "local/lib/python*/dist-packages", "local/lib/python*/site-packages")
    return [d for p in pats for d in sorted(env.glob(p)) if d.is_dir()]


def environment_dependencies(env: Path, source: str) -> list[Dependency]:
    """Pacotes instalados num venv/diretório (lidos direto do site-packages) ou num executável Python."""
    if env.is_dir():
        sites = _site_dirs(env)
        if not sites:
            raise ResolveError(f"{env}: não encontrei site-packages (passe o venv, o site-packages ou o python)")
        import importlib.metadata as m
        raw = []
        for d in m.distributions(path=[str(s) for s in sites]):
            try:
                raw.append([d.metadata["Name"], d.version, d.requires or []])
            except Exception:  # noqa: BLE001 — metadado quebrado num pacote não derruba a leitura
                continue
    elif env.is_file():
        try:
            proc = subprocess.run([str(env), "-I", "-c", _ENV_SCRIPT], capture_output=True, text=True, timeout=120)
            raw = json.loads(proc.stdout)
        except (OSError, ValueError, subprocess.TimeoutExpired) as e:
            raise ResolveError(f"{env}: não consegui listar os pacotes ({e.__class__.__name__})") from e
    else:
        raise ResolveError(f"{env}: não existe")
    items = [(_norm_py(n), v, r, False) for n, v, r in raw if n and v]
    if not items:
        raise ResolveError(f"{env}: nenhum pacote instalado encontrado")
    return _to_deps(items, source, direct_known=False)
