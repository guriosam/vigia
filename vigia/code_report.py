"""Saídas da análise de código: texto, JSON, SARIF, Markdown e anotações do GitHub."""
from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .code import CodeFinding, CodeResult
from .report import _COLORS, _LABEL, BOLD, DIM, GREEN, RESET, _gh_escape
from .severity import passes

CODE_LEVELS = ["high", "medium", "low"]  # Snyk Code não usa "crítica"


def _shown(result: CodeResult, threshold: str) -> list[CodeFinding]:
    return [f for f in result.findings if passes(f.severity, threshold)]


def text(result: CodeResult, color: bool = True, threshold: str = "low") -> str:
    c = (lambda code, s: f"{code}{s}{RESET}") if color else (lambda code, s: s)
    shown = _shown(result, threshold)
    lines = [c(BOLD, f"vigia {__version__} — análise de código (Semgrep)"), "",
             f"Alvo: {result.root}", f"Arquivos analisados: {result.files_scanned}"]
    if result.baseline:
        lines.append(f"Só problemas introduzidos desde {result.baseline[:10]}")
    lines.append("")
    for f in shown:
        sev = c(_COLORS[f.severity], f"✗ [{_LABEL[f.severity]}]")
        lines.append(f"{sev} {c(BOLD, f.title)}")
        lines.append(f"   {f.path}:{f.line}" + (c(DIM, "  (código de teste)") if f.in_test else ""))
        msg = f.message if len(f.message) <= 260 else f.message[:257] + "…"
        lines.append(f"   {msg}")
        meta = [x for x in (", ".join(c.split(':')[0] for c in f.cwe), ", ".join(f.owasp[:1]),
                            f"regra {f.rule}" + (f" +{len(f.rules) - 1}" if len(f.rules) > 1 else ""),
                            f"confiança {f.confidence.lower()}" if f.confidence else "", f.url or "") if x]
        lines.append(c(DIM, "   " + " · ".join(meta)))
        lines.append("")
    counts = Counter(f.severity for f in shown)
    if shown:
        parts = [c(_COLORS[l], f"{counts[l]} {_LABEL[l].lower()}") for l in CODE_LEVELS if counts[l]]
        lines.append(c(BOLD, f"Encontrados {len(shown)} problemas em {len({f.path for f in shown})} arquivos: ")
                     + ", ".join(parts))
    else:
        lines.append(c(GREEN, "✓ Nenhum problema de segurança encontrado no código."))
    if result.ignored:
        lines.append(c(DIM, f"{len(result.ignored)} achado(s) ignorado(s) via .vigiaignore."))
    for e in result.errors[:10]:
        lines.append(c(DIM, f"Aviso do Semgrep: {e}"))
    return "\n".join(lines)


def _dict(f: CodeFinding) -> dict:
    return {"rule": f.rule, "rules": f.rules, "title": f.title, "severity": f.severity,
            "semgrepSeverity": f.semgrep_severity, "file": f.path, "line": f.line, "endLine": f.end_line,
            "message": f.message, "cwe": f.cwe, "owasp": f.owasp, "confidence": f.confidence,
            "url": f.url, "inTest": f.in_test}


def to_json(result: CodeResult) -> str:
    counts = Counter(f.severity for f in result.findings)
    return json.dumps({"tool": {"name": "vigia-code", "version": __version__, "engine": "semgrep"},
                       "target": str(result.root), "ok": not result.findings,
                       "filesScanned": result.files_scanned, "baseline": result.baseline,
                       "summary": {l: counts[l] for l in CODE_LEVELS},
                       "issues": [_dict(f) for f in result.findings],
                       "ignored": [f.rule for f in result.ignored], "errors": result.errors},
                      indent=2, ensure_ascii=False)


_SARIF_LEVEL = {"high": "error", "medium": "warning", "low": "note"}
_SECURITY_SEVERITY = {"high": "8.0", "medium": "5.5", "low": "2.0"}  # usado pelo GitHub para ordenar


def to_sarif(result: CodeResult) -> str:
    rules, seen, results = [], set(), []
    for f in result.findings:
        rid = f.rules[0]
        if rid not in seen:
            seen.add(rid)
            rules.append({"id": rid, "name": f.rule, "shortDescription": {"text": f.title},
                          "fullDescription": {"text": f.message}, "helpUri": f.url,
                          "properties": {"security-severity": _SECURITY_SEVERITY[f.severity],
                                         "tags": ["security", *[c.split(":")[0] for c in f.cwe]]}})
        results.append({"ruleId": rid, "level": _SARIF_LEVEL[f.severity], "message": {"text": f.message},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": f.path},
                            "region": {"startLine": f.line, "endLine": f.end_line, "startColumn": f.column}}}]})
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": {"name": "vigia-code", "version": __version__,
                                                     "informationUri": "https://semgrep.dev", "rules": rules}},
                                 "results": results}]}, indent=2, ensure_ascii=False)


def to_markdown(result: CodeResult, threshold: str = "low") -> str:
    icon = {"high": "🔴", "medium": "🟠", "low": "🔵"}
    shown = _shown(result, threshold)
    counts = Counter(f.severity for f in shown)
    out = ["## 🔎 vigia — análise de código", "",
           f"**{result.files_scanned}** arquivos analisados com Semgrep."
           + (f" Só problemas **introduzidos** desde `{result.baseline[:10]}`." if result.baseline else ""), ""]
    if not shown:
        out.append("✅ **Nenhum problema de segurança encontrado no código.**")
    else:
        out += ["| " + " | ".join(f"{icon[l]} {_LABEL[l].title()}" for l in CODE_LEVELS) + " |",
                "|---|---|---|", "| " + " | ".join(str(counts[l]) for l in CODE_LEVELS) + " |", "",
                "| Severidade | Problema | Local | CWE | Regra |", "|---|---|---|---|---|"]
        for f in shown[:300]:
            title = f.title.replace("|", "\\|")
            link = f"[{f.rule}]({f.url})" if f.url else f"`{f.rule}`"
            out.append(f"| {icon[f.severity]} {_LABEL[f.severity].title()} | {title} | `{f.path}:{f.line}` "
                       f"| {', '.join(c.split(':')[0] for c in f.cwe) or '—'} | {link} |")
    if result.ignored:
        out.append(f"\n_{len(result.ignored)} achado(s) ignorado(s) via `.vigiaignore`._")
    return "\n".join(out) + "\n"


def to_github_annotations(result: CodeResult, threshold: str = "low") -> str:
    level = {"high": "error", "medium": "warning", "low": "notice"}
    lines = []
    for f in _shown(result, threshold):
        title = f"[{_LABEL[f.severity]}] {f.title}"
        body = f.message + (f"\nRegra: {f.rule}" + (f" · {f.url}" if f.url else ""))
        lines.append(f"::{level[f.severity]} file={f.path},line={f.line},endLine={f.end_line},"
                     f"title={_gh_escape(title).replace(',', '%2C').replace(':', '%3A')}::{_gh_escape(body)}")
    return "\n".join(lines)
