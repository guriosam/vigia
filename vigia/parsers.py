"""Leitores de manifestos/lockfiles. Cada parser devolve uma lista de Dependency."""
from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path

from .graph import roots_without_parents, shortest_paths


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str
    ecosystem: str  # nome do ecossistema no OSV
    source: str     # arquivo de origem (relativo)
    direct: bool | None = None  # None = desconhecido
    dev: bool = False
    # caminho de quem introduziu o pacote, ex.: ("express@4.17.1",). Não entra na identidade.
    via: tuple[str, ...] = field(default=(), compare=False, hash=False)


def _npm_name_from_path(path: str) -> str:
    return path.rsplit("node_modules/", 1)[-1]


def parse_package_lock(path: Path) -> list[Dependency]:
    data = json.loads(path.read_text(encoding="utf-8"))
    deps: list[Dependency] = []
    src = path.name
    if "packages" in data:  # lockfileVersion 2/3
        packages = data["packages"]
        root = packages.get("", {})
        direct = set(root.get("dependencies", {})) | set(root.get("devDependencies", {})) \
            | set(root.get("optionalDependencies", {}))

        def resolve(from_key: str, name: str) -> str | None:
            """Resolução do Node: sobe pelas pastas node_modules até achar o pacote."""
            k = from_key
            while True:
                cand = (f"{k}/node_modules/{name}" if k else f"node_modules/{name}")
                if cand in packages:
                    target = packages[cand]
                    return target.get("resolved") if target.get("link") else cand
                if not k:
                    return None
                idx = k.rfind("node_modules/")
                k = k[:idx].rstrip("/") if idx > 0 else ""

        edges: dict[str, list[str]] = {}
        for key, info in packages.items():
            names = {**info.get("dependencies", {}), **info.get("optionalDependencies", {})}
            if key == "" or not info.get("link"):
                names.update(info.get("devDependencies", {}) if "node_modules/" not in key else {})
            edges[key] = [c for n in names if (c := resolve(key, n))]
        workspaces = [k for k in packages if k and "node_modules/" not in k]
        paths = shortest_paths(edges, [""] + workspaces)

        def label(k: str) -> str:
            info = packages.get(k, {})
            return f"{info.get('name') or _npm_name_from_path(k)}@{info.get('version', '?')}"

        for key, info in packages.items():
            if not key or info.get("link") or "version" not in info:
                continue
            if "node_modules/" not in key:  # pacote de workspace
                continue
            name = info.get("name") or _npm_name_from_path(key)
            top_level = key.count("node_modules/") == 1
            via = tuple(label(k) for k in paths.get(key, []) if k and "node_modules/" in k)
            deps.append(Dependency(name, info["version"], "npm", src,
                                   direct=top_level and name in direct,
                                   dev=bool(info.get("dev") or info.get("devOptional")), via=via))
    else:  # lockfileVersion 1
        def walk(tree: dict, depth: int) -> None:
            for name, info in tree.items():
                if "version" in info and not info["version"].startswith(("file:", "link:", "git")):
                    deps.append(Dependency(name, info["version"], "npm", src,
                                           direct=depth == 0, dev=bool(info.get("dev"))))
                walk(info.get("dependencies", {}), depth + 1)
        walk(data.get("dependencies", {}), 0)
    return deps


def _split_name_spec(spec: str) -> str:
    spec = spec.strip().strip('"')
    at = spec.rfind("@")
    return spec[:at] if at > 0 else spec


def parse_yarn_lock(path: Path) -> list[Dependency]:
    deps: list[Dependency] = []
    name: str | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        if not line.startswith(" "):
            header = line.rstrip(":")
            first = header.split(",")[0]
            if first.strip('"').startswith("__metadata") or "workspace:" in header or "link:" in header:
                name = None
                continue
            name = _split_name_spec(first)
            continue
        m = re.match(r'^\s{2}version:?\s+"?([^"\s]+)"?', line)
        if m and name:
            deps.append(Dependency(name, m.group(1), "npm", path.name))
            name = None
    return deps


_VERSION_RE = re.compile(r"^\d+(\.\d+)*([-+.][0-9A-Za-z.-]+)?$")


def parse_pnpm_lock(path: Path) -> list[Dependency]:
    deps: dict[tuple[str, str], Dependency] = {}
    in_packages = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        if not line.startswith(" "):
            in_packages = line.rstrip() == "packages:"
            continue
        if not in_packages or not re.match(r"^  \S", line) or not line.rstrip().endswith(":"):
            continue
        key = line.strip().rstrip(":").strip("'\"").lstrip("/")
        key = re.sub(r"\(.*\)$", "", key)  # sufixo de peer deps
        at = key.rfind("@")
        name, ver = (key[:at], key[at + 1:]) if at > 0 else ("", "")
        if not _VERSION_RE.match(ver):  # formato antigo: /nome/versao
            name, _, ver = key.rpartition("/")
        if name and _VERSION_RE.match(ver):
            deps[(name, ver)] = Dependency(name, ver, "npm", path.name)
    return list(deps.values())


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements(path: Path, _seen: set[Path] | None = None) -> list[Dependency]:
    seen = _seen or set()
    if path.resolve() in seen:
        return []
    seen.add(path.resolve())
    deps: list[Dependency] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split(" #")[0].strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^-(?:r|-requirement)\s*(\S+)", line)
        if m:
            inc = path.parent / m.group(1)
            if inc.exists():
                deps += parse_requirements(inc, seen)
            continue
        if line.startswith("-"):
            continue
        line = line.split(";")[0].strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s,\\]+)$", line)
        if m:
            deps.append(Dependency(_norm_py(m.group(1)), m.group(3), "PyPI", path.name, direct=True))
    return deps


def parse_pipfile_lock(path: Path) -> list[Dependency]:
    data = json.loads(path.read_text(encoding="utf-8"))
    deps = []
    for section, dev in (("default", False), ("develop", True)):
        for name, info in data.get(section, {}).items():
            ver = str(info.get("version", ""))
            if ver.startswith("=="):
                deps.append(Dependency(_norm_py(name), ver[2:], "PyPI", path.name, dev=dev))
    return deps


def _pyproject_direct(path: Path) -> set[str] | None:
    """Dependências declaradas no pyproject.toml ao lado do lockfile (PEP 621 e Poetry)."""
    pp = path.parent / "pyproject.toml"
    if not pp.exists():
        return None
    try:
        data = tomllib.loads(pp.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError:
        return None
    names: set[str] = set()
    project = data.get("project", {})
    specs = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        specs += group
    for group in data.get("dependency-groups", {}).values():
        specs += [g for g in group if isinstance(g, str)]
    for spec in specs:
        if m := re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec):
            names.add(_norm_py(m.group(1)))
    poetry = data.get("tool", {}).get("poetry", {})
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    for t in tables:
        names |= {_norm_py(n) for n in t if n.lower() != "python"}
    return names or None


def _py_graph(nodes: dict[str, str], edges: dict[str, list[str]], direct: set[str] | None):
    roots = [n for n in nodes if n in direct] if direct else roots_without_parents(nodes, edges)
    paths = shortest_paths(edges, roots)
    return {n: tuple(f"{p}@{nodes[p]}" for p in paths.get(n, [])) for n in nodes}, set(roots)


def parse_poetry_lock(path: Path) -> list[Dependency]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    pkgs = [p for p in data.get("package", [])
            if p.get("source", {}).get("type") not in ("directory", "file", "git", "url")]
    nodes = {_norm_py(p["name"]): p["version"] for p in pkgs}
    edges = {_norm_py(p["name"]): [c for d in p.get("dependencies", {}) if (c := _norm_py(d)) in nodes]
             for p in pkgs}
    declared = _pyproject_direct(path)
    via, roots = _py_graph(nodes, edges, declared)
    return [Dependency(_norm_py(p["name"]), p["version"], "PyPI", path.name,
                       direct=(_norm_py(p["name"]) in roots) if declared else None,
                       dev=p.get("category") == "dev", via=via[_norm_py(p["name"])]) for p in pkgs]


def parse_uv_lock(path: Path) -> list[Dependency]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    all_pkgs = data.get("package", [])

    def dep_names(pkg):
        names = [d["name"] for d in pkg.get("dependencies", [])]
        for group in (pkg.get("optional-dependencies") or {}).values():
            names += [d["name"] for d in group]
        for group in (pkg.get("dev-dependencies") or {}).values():
            names += [d["name"] for d in group]
        return [_norm_py(n) for n in names]

    local = [p for p in all_pkgs if "registry" not in p.get("source", {})]
    pkgs = [p for p in all_pkgs if "registry" in p.get("source", {}) and "version" in p]
    nodes = {_norm_py(p["name"]): p["version"] for p in pkgs}
    edges = {_norm_py(p["name"]): [c for c in dep_names(p) if c in nodes] for p in pkgs}
    direct = {c for p in local for c in dep_names(p)}
    via, roots = _py_graph(nodes, edges, direct or None)
    return [Dependency(_norm_py(p["name"]), p["version"], "PyPI", path.name,
                       direct=(_norm_py(p["name"]) in roots) if direct else None,
                       via=via[_norm_py(p["name"])]) for p in pkgs]


def parse_cargo_lock(path: Path) -> list[Dependency]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    pkgs = data.get("package", [])
    by_name: dict[str, list[tuple[str, str]]] = {}
    for p in pkgs:
        by_name.setdefault(p["name"], []).append((p["name"], p["version"]))

    def target(spec: str):
        name, *rest = spec.split()
        cands = by_name.get(name, [])
        return next((c for c in cands if rest and c[1] == rest[0]), cands[0] if cands else None)

    edges = {(p["name"], p["version"]): [t for d in p.get("dependencies", []) if (t := target(d))] for p in pkgs}
    local = [(p["name"], p["version"]) for p in pkgs if "source" not in p]
    direct = {c for n in local for c in edges[n] if c not in local}
    paths = shortest_paths(edges, local)
    return [Dependency(p["name"], p["version"], "crates.io", path.name,
                       direct=(p["name"], p["version"]) in direct,
                       via=tuple(f"{n}@{v}" for n, v in paths.get((p["name"], p["version"]), [])
                                 if (n, v) not in local))
            for p in pkgs if "source" in p]


def parse_go_mod(path: Path) -> list[Dependency]:
    deps = []
    in_block = False
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if line.startswith("require "):
            line = line[len("require "):]
        elif not in_block:
            continue
        m = re.match(r"^(\S+)\s+v(\S+)(.*)$", line)
        if m:
            deps.append(Dependency(m.group(1), m.group(2), "Go", path.name,
                                   direct="// indirect" not in m.group(3)))
    return deps


def parse_composer_lock(path: Path) -> list[Dependency]:
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = [(pkg, dev) for section, dev in (("packages", False), ("packages-dev", True))
               for pkg in data.get(section) or []]
    nodes = {pkg["name"].lower(): pkg.get("version", "").lstrip("v") for pkg, _ in entries}
    edges = {pkg["name"].lower(): [n.lower() for n in {**pkg.get("require", {}), **pkg.get("require-dev", {})}
                                   if n.lower() in nodes] for pkg, _ in entries}
    direct = None
    cj = path.parent / "composer.json"
    if cj.exists():
        try:
            manifest = json.loads(cj.read_text(encoding="utf-8"))
            direct = {n.lower() for n in {**manifest.get("require", {}), **manifest.get("require-dev", {})}}
        except json.JSONDecodeError:
            pass
    roots = [n for n in nodes if n in direct] if direct else roots_without_parents(nodes, edges)
    paths = shortest_paths(edges, roots)
    deps = []
    for pkg, dev in entries:
        ver = pkg.get("version", "").lstrip("v")
        if ver and not ver.startswith("dev-"):
            key = pkg["name"].lower()
            deps.append(Dependency(pkg["name"], ver, "Packagist", path.name, dev=dev,
                                   direct=(key in direct) if direct else None,
                                   via=tuple(f"{n}@{nodes[n]}" for n in paths.get(key, []))))
    return deps


def parse_gemfile_lock(path: Path) -> list[Dependency]:
    deps = []
    section = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith(" "):
            section = line.strip()
            continue
        if section != "GEM":
            continue
        m = re.match(r"^ {4}([^\s(]+) \(([^)]+)\)$", line)
        if m:
            ver = re.sub(r"-(x86|x64|arm|aarch|java|universal|mingw|darwin|linux).*$", "", m.group(2))
            deps.append(Dependency(m.group(1), ver, "RubyGems", path.name))
    return deps


def parse_pom(path: Path) -> list[Dependency]:
    root = ET.parse(path).getroot()
    ns = {"m": root.tag[1:].split("}")[0]} if root.tag.startswith("{") else {}
    p = "m:" if ns else ""

    def text(el, tag):
        found = el.find(p + tag, ns)
        return found.text.strip() if found is not None and found.text else None

    props = {}
    props_el = root.find(p + "properties", ns)
    if props_el is not None:
        for el in props_el:
            props[el.tag.split("}")[-1]] = (el.text or "").strip()
    if (v := text(root, "version")):
        props["project.version"] = v

    def resolve(v):
        return re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group(0)), v) if v else v

    deps = []
    for dep in root.iter(f"{{{ns['m']}}}dependency" if ns else "dependency"):
        g, a, v = text(dep, "groupId"), text(dep, "artifactId"), resolve(text(dep, "version"))
        if g and a and v and "${" not in v and not v.startswith("["):
            deps.append(Dependency(f"{resolve(g)}:{a}", v, "Maven", path.name, direct=True,
                                   dev=text(dep, "scope") == "test"))
    return deps


def parse_gradle_lockfile(path: Path) -> list[Dependency]:
    deps = []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([^#:\s]+):([^:\s]+):([^=\s]+)=(.*)$", line.strip())
        if m:
            confs = m.group(4)
            dev = bool(confs) and all(c.startswith("test") for c in confs.split(","))
            deps.append(Dependency(f"{m.group(1)}:{m.group(2)}", m.group(3), "Maven", path.name, dev=dev))
    return deps


def parse_nuget_lock(path: Path) -> list[Dependency]:
    data = json.loads(path.read_text(encoding="utf-8"))
    deps = {}
    for framework in data.get("dependencies", {}).values():
        for name, info in framework.items():
            if info.get("type") == "Project" or "resolved" not in info:
                continue
            deps[(name, info["resolved"])] = Dependency(name, info["resolved"], "NuGet", path.name,
                                                        direct=info.get("type") == "Direct")
    return list(deps.values())


# (padrão de nome de arquivo, parser)
PARSERS = [
    ("package-lock.json", parse_package_lock),
    ("npm-shrinkwrap.json", parse_package_lock),
    ("yarn.lock", parse_yarn_lock),
    ("pnpm-lock.yaml", parse_pnpm_lock),
    ("requirements*.txt", parse_requirements),
    ("Pipfile.lock", parse_pipfile_lock),
    ("poetry.lock", parse_poetry_lock),
    ("uv.lock", parse_uv_lock),
    ("Cargo.lock", parse_cargo_lock),
    ("go.mod", parse_go_mod),
    ("composer.lock", parse_composer_lock),
    ("Gemfile.lock", parse_gemfile_lock),
    ("pom.xml", parse_pom),
    ("gradle.lockfile", parse_gradle_lockfile),
    ("packages.lock.json", parse_nuget_lock),
]

SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "env", "__pycache__", "vendor", "target",
             "dist", "build", ".tox", ".next", ".nuxt", "site-packages", ".gradle", ".idea"}


def parser_for(path: Path):
    for pattern, fn in PARSERS:
        if fnmatch(path.name, pattern):
            return fn
    return None


def find_manifests(root: Path, max_depth: int = 6) -> list[Path]:
    return find_files(root, lambda p: parser_for(p) is not None, max_depth)


def find_files(root: Path, match, max_depth: int = 6) -> list[Path]:
    if root.is_file():
        return [root] if match(root) else []
    found = []

    def walk(d: Path, depth: int) -> None:
        try:
            entries = sorted(d.iterdir())
        except PermissionError:
            return
        for e in entries:
            if e.is_dir():
                if depth < max_depth and e.name not in SKIP_DIRS and not e.name.startswith("."):
                    walk(e, depth + 1)
            elif match(e):
                found.append(e)

    walk(root, 0)
    return found


def missing_lockfile_hints(root: Path, manifests: list[Path]) -> list[str]:
    """Avisa quando há manifesto sem lockfile (versões não resolvidas)."""
    hints = []
    if root.is_file():
        return hints
    dirs_with_lock = {m.parent for m in manifests}
    for pkg_json in root.rglob("package.json"):
        if any(part in SKIP_DIRS for part in pkg_json.parts):
            continue
        if pkg_json.parent not in dirs_with_lock:
            hints.append(f"{pkg_json.relative_to(root)}: sem lockfile — rode `npm install` (ou yarn/pnpm) "
                         "para gerar um e permitir a análise.")
    return hints[:10]
