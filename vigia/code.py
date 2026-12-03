"""Análise de código (SAST) usando o Semgrep, com severidade no padrão do Snyk Code.

De-para de severidade (ver docs/severidade.md):
  Semgrep ERROR / CRITICAL / HIGH  -> alta
  Semgrep WARNING / MEDIUM         -> média
  Semgrep INFO / LOW / INVENTORY   -> baixa
  arquivo/pasta com "test" no nome -> baixa (regra do Snyk Code)
Como no Snyk Code, não existe "crítica" para achados de código.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from .severity import RANK

DEFAULT_CONFIGS = ["p/default"]

_SEMGREP_TO_LEVEL = {
    "CRITICAL": "high", "ERROR": "high", "HIGH": "high",
    "WARNING": "medium", "MEDIUM": "medium",
    "INFO": "low", "LOW": "low", "INVENTORY": "low", "EXPERIMENT": "low",
}
_CONF = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
_TEST_RE = re.compile(r"test", re.IGNORECASE)


class SemgrepError(RuntimeError):
    pass


@dataclass
class CodeFinding:
    rule: str                 # id curto da regra principal
    rules: list[str]          # todas as regras que apontaram o mesmo problema
    path: str
    line: int
    end_line: int
    column: int
    message: str
    severity: str             # low | medium | high (escala do Snyk Code)
    semgrep_severity: str
    cwe: list[str] = field(default_factory=list)
    owasp: list[str] = field(default_factory=list)
    confidence: str | None = None
    url: str | None = None
    in_test: bool = False
    vuln_class: str | None = None

    @property
    def title(self) -> str:
        if self.vuln_class and self.vuln_class.lower() != "other":
            return self.vuln_class
        if self.cwe:
            return re.sub(r"^CWE-\d+:\s*", "", self.cwe[0])
        return self.rule


def code_severity(semgrep_severity: str, path: str) -> tuple[str, bool]:
    """(nível, está_em_teste). Mesma regra do Snyk Code: código de teste é sempre baixa."""
    in_test = bool(_TEST_RE.search(path))
    if in_test:
        return "low", True
    return _SEMGREP_TO_LEVEL.get(semgrep_severity.upper(), "medium"), False


def find_semgrep() -> str | None:
    return os.environ.get("VIGIA_SEMGREP") or shutil.which("semgrep")


def run_semgrep(target: Path, configs: list[str], semgrep: str, timeout: int = 1800) -> dict:
    cmd = [semgrep, "scan", "--json", "--metrics=off", "--quiet", "--disable-version-check"]
    for c in configs:
        cmd += ["--config", c]
    cmd.append(str(target))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raise SemgrepError(f"Semgrep passou de {timeout}s") from e
    if not proc.stdout.strip():
        raise SemgrepError(f"Semgrep falhou (código {proc.returncode}): {proc.stderr.strip()[-800:]}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        raise SemgrepError(f"Saída inesperada do Semgrep: {proc.stdout[:300]}") from e


def _relpath(p: str, target: Path) -> str:
    path = Path(p)  # passamos caminho absoluto ao Semgrep, então ele devolve absolutos
    try:
        return str(path.resolve().relative_to(Path.cwd()))
    except ValueError:
        return p


def parse_results(data: dict, target: Path) -> list[CodeFinding]:
    grouped: dict[tuple, list[list]] = {}
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {}) or {}
        path = _relpath(r["path"], target)
        sev_raw = extra.get("severity", "WARNING")
        level, in_test = code_severity(sev_raw, path)
        cwe = [c for c in (meta.get("cwe") if isinstance(meta.get("cwe"), list) else [meta.get("cwe")]) if c]
        owasp = [o for o in (meta.get("owasp") if isinstance(meta.get("owasp"), list) else [meta.get("owasp")]) if o]
        rule = r["check_id"].rsplit(".", 1)[-1]
        refs = meta.get("references") or []
        f = CodeFinding(
            rule=rule, rules=[r["check_id"]], path=path, line=r["start"]["line"], end_line=r["end"]["line"],
            column=r["start"].get("col", 1), message=" ".join(extra.get("message", "").split()),
            severity=level, semgrep_severity=sev_raw, cwe=cwe, owasp=owasp,
            confidence=meta.get("confidence"), url=meta.get("shortlink") or (refs[0] if refs else None),
            in_test=in_test,
            vuln_class=((meta.get("vulnerability_class") or [None])[0] or "").strip() or None,
        )
        # Várias regras costumam apontar o mesmo problema (ex.: 3 regras de command injection na mesma linha):
        # junta achados da mesma linha com a mesma classe de vulnerabilidade, a mesma CWE ou a mesma regra.
        keys = {("rule", rule)} | {("cwe", c.split(":")[0]) for c in cwe}
        if f.vuln_class and f.vuln_class.lower() != "other":
            keys.add(("class", f.vuln_class.lower()))
        match = next((g for g in grouped.get((path, f.line), []) if g[0] & keys), None)
        if match:
            match[0].update(keys)
            g = match[1]
            rules = g.rules + [r["check_id"]]
            better = (RANK[f.severity], _CONF.get(f.confidence, 0)) > (RANK[g.severity], _CONF.get(g.confidence, 0))
            match[1] = f if better else g
            match[1].rules = rules
            match[1].cwe = list(dict.fromkeys(g.cwe + cwe))
        else:
            grouped.setdefault((path, f.line), []).append([keys, f])
    flat = [item[1] for items in grouped.values() for item in items]
    return sorted(flat, key=lambda f: (-RANK[f.severity], f.path, f.line))


@dataclass
class CodeResult:
    root: Path
    findings: list[CodeFinding]
    ignored: list[CodeFinding]
    errors: list[str]
    files_scanned: int


def load_code_ignores(path: Path) -> set[str]:
    """No .vigiaignore, linhas `code:<regra>` ou `code:<regra>:<arquivo>` ignoram achados de código."""
    out = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.split("#")[0].strip()
            if line.startswith("code:"):
                out.add(line[5:].split()[0])
    return out


def _ignored(f: CodeFinding, ignores: set[str]) -> bool:
    names = {f.rule, *f.rules, *(r.rsplit(".", 1)[-1] for r in f.rules)}
    return any(n in ignores or f"{n}:{f.path}" in ignores for n in names)


def scan_code(target: Path, configs: list[str] | None = None, ignore_file: Path | None = None,
              progress=lambda m: None) -> CodeResult:
    semgrep = find_semgrep()
    if not semgrep:
        raise SemgrepError("Semgrep não encontrado. Instale com `pipx install semgrep` (ou `pip install semgrep`).")
    target = target.resolve()
    configs = configs or DEFAULT_CONFIGS
    progress(f"Rodando Semgrep ({', '.join(configs)})…")
    data = run_semgrep(target, configs, semgrep)
    findings = parse_results(data, target)
    base = target if target.is_dir() else target.parent
    ignores = load_code_ignores(ignore_file or base / ".vigiaignore")
    kept = [f for f in findings if not _ignored(f, ignores)]
    ignored = [f for f in findings if _ignored(f, ignores)]
    errors = [f"{e.get('path', '')}: {e.get('message', e.get('type', 'erro'))}".strip(": ")[:300]
              for e in data.get("errors", []) if e.get("level", "error") == "error"]
    scanned = len((data.get("paths") or {}).get("scanned", []))
    return CodeResult(target, kept, ignored, errors, scanned)
