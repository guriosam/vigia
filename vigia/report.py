"""Saídas: terminal (texto colorido), JSON, SARIF (GitHub Code Scanning) e HTML."""
from __future__ import annotations

import html
import json
from collections import Counter

from . import __version__
from .scanner import Finding, ScanResult
from .severity import LEVELS, passes

_COLORS = {"critical": "\033[1;35m", "high": "\033[1;31m", "medium": "\033[33m",
           "low": "\033[36m", "unknown": "\033[37m"}
_LABEL = {"critical": "CRÍTICA", "high": "ALTA", "medium": "MÉDIA", "low": "BAIXA", "unknown": "SEM NOTA"}
BOLD, DIM, GREEN, RESET = "\033[1m", "\033[2m", "\033[32m", "\033[0m"


def _counts(findings: list[Finding]) -> Counter:
    return Counter(f.severity for f in findings)


def text(result: ScanResult, color: bool = True, threshold: str = "low") -> str:
    c = (lambda code, s: f"{code}{s}{RESET}") if color else (lambda code, s: s)
    lines = [c(BOLD, f"vigia {__version__} — análise de dependências"), ""]
    lines.append(f"Alvo: {result.root}")
    if result.manifests:
        lines.append("Arquivos analisados: " + ", ".join(str(m.relative_to(
            result.root if result.root.is_dir() else result.root.parent)) for m in result.manifests))
    lines.append(f"Dependências testadas: {len(result.dependencies)}")
    lines.append("")

    shown = [f for f in result.findings if passes(f.severity, threshold)]
    for rem in result.remediations:
        fs = [f for f in rem.fixes if f in shown]
        if not fs:
            continue
        dep = rem.dep
        tag = "" if dep.direct is None else (" (direta)" if dep.direct else " (transitiva)")
        if rem.upgrade_to:
            head = f"Atualize {dep.name}@{dep.version} → {rem.upgrade_to} para corrigir {len(fs)} problema(s)"
        else:
            head = f"{dep.name}@{dep.version}: {len(fs)} problema(s) sem versão corrigida disponível"
        lines.append(c(BOLD, head) + c(DIM, f"  [{dep.ecosystem} · {dep.source}{tag}]"))
        for f in fs:
            score = f" {f.score:.1f}" if f.score is not None else ""
            sev = c(_COLORS[f.severity], f"✗ [{_LABEL[f.severity]}{score}]")
            lines.append(f"  {sev} {f.summary or f.id}")
            extra = f"{f.id}" + (f" ({', '.join(a for a in f.aliases if a.startswith('CVE-'))})"
                                 if any(a.startswith("CVE-") for a in f.aliases) else "")
            fix = f"corrigido em {', '.join(f.fixed_in[-3:])}" if f.fixed_in else "sem correção publicada"
            lines.append(c(DIM, f"      {extra} · {fix} · {f.url}"))
        lines.append("")

    counts = _counts(shown)
    if shown:
        parts = [c(_COLORS[l], f"{counts[l]} {_LABEL[l].lower()}") for l in reversed(LEVELS) if counts[l]]
        pkgs = len({f.dep for f in shown})
        lines.append(c(BOLD, f"Encontradas {len(shown)} vulnerabilidades em {pkgs} pacotes: ") + ", ".join(parts))
        fixable = sum(1 for f in shown if f.recommended_fix)
        lines.append(f"{fixable} de {len(shown)} têm correção disponível por atualização.")
    elif result.dependencies:
        lines.append(c(GREEN, "✓ Nenhuma vulnerabilidade conhecida encontrada."))
    if result.ignored:
        lines.append(c(DIM, f"{len(result.ignored)} vulnerabilidade(s) ignorada(s) via .vigiaignore."))
    for h in result.hints:
        lines.append(c(DIM, f"Dica: {h}"))
    for e in result.errors:
        lines.append(c(_COLORS["high"], f"Erro: {e}"))
    return "\n".join(lines)


def _finding_dict(f: Finding) -> dict:
    return {
        "id": f.id, "aliases": f.aliases, "title": f.summary, "severity": f.severity, "cvssScore": f.score,
        "package": f.dep.name, "version": f.dep.version, "ecosystem": f.dep.ecosystem,
        "from": f.dep.source, "direct": f.dep.direct, "fixedIn": f.fixed_in,
        "recommendedFix": f.recommended_fix, "cwe": f.cwes, "url": f.url,
    }


def to_json(result: ScanResult) -> str:
    counts = _counts(result.findings)
    return json.dumps({
        "tool": {"name": "vigia", "version": __version__},
        "target": str(result.root),
        "ok": not result.findings,
        "dependencyCount": len(result.dependencies),
        "manifests": [str(m) for m in result.manifests],
        "summary": {l: counts[l] for l in reversed(LEVELS)},
        "vulnerabilities": [_finding_dict(f) for f in result.findings],
        "remediation": [{"package": r.dep.name, "from": r.dep.version, "upgradeTo": r.upgrade_to,
                         "fixes": [f.id for f in r.fixes], "file": r.dep.source} for r in result.remediations],
        "ignored": [f.id for f in result.ignored],
        "errors": result.errors,
    }, indent=2, ensure_ascii=False)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "unknown": "note"}


def to_sarif(result: ScanResult) -> str:
    rules, seen = [], set()
    results = []
    for f in result.findings:
        if f.id not in seen:
            seen.add(f.id)
            rules.append({
                "id": f.id, "name": f.id,
                "shortDescription": {"text": f.summary or f.id},
                "helpUri": f.url,
                "properties": {"security-severity": str(f.score if f.score is not None else
                                                       {"critical": 9.5, "high": 8.0, "medium": 5.5,
                                                        "low": 2.0}.get(f.severity, 5.0)),
                               "tags": ["security", *f.cwes]},
            })
        fix = f" Atualize para {f.recommended_fix}." if f.recommended_fix else ""
        results.append({
            "ruleId": f.id, "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.dep.name}@{f.dep.version}: {f.summary}.{fix}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.dep.source},
                                                "region": {"startLine": 1}}}],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "vigia", "version": __version__,
                                      "informationUri": "https://osv.dev", "rules": rules}},
                  "results": results}],
    }, indent=2, ensure_ascii=False)


_HTML_COLORS = {"critical": "#9b1c6c", "high": "#c62828", "medium": "#b26a00", "low": "#1565c0", "unknown": "#616161"}


def to_html(result: ScanResult) -> str:
    e = html.escape
    counts = _counts(result.findings)
    cards = "".join(
        f'<div class="card" style="border-color:{_HTML_COLORS[l]}"><b style="color:{_HTML_COLORS[l]}">'
        f'{counts[l]}</b><span>{_LABEL[l].title()}</span></div>' for l in reversed(LEVELS) if l != "unknown" or counts[l])
    blocks = []
    for r in result.remediations:
        action = (f"Atualize para <code>{e(r.upgrade_to)}</code>" if r.upgrade_to else "Sem correção disponível")
        rows = "".join(
            f'<tr><td><span class="sev" style="background:{_HTML_COLORS[f.severity]}">{_LABEL[f.severity]}'
            f'{f" {f.score:.1f}" if f.score is not None else ""}</span></td>'
            f'<td><a href="{e(f.url)}">{e(f.id)}</a><br><small>{e(", ".join(a for a in f.aliases if a.startswith("CVE-")))}</small></td>'
            f'<td>{e(f.summary)}</td><td>{e(", ".join(f.fixed_in[-3:]) or "—")}</td></tr>' for f in r.fixes)
        blocks.append(f'<section><h3>{e(r.dep.name)}@{e(r.dep.version)} <small>{e(r.dep.ecosystem)} · '
                      f'{e(r.dep.source)}</small></h3><p>{action} — {len(r.fixes)} problema(s)</p>'
                      f'<table><tr><th>Severidade</th><th>ID</th><th>Descrição</th><th>Corrigido em</th></tr>'
                      f'{rows}</table></section>')
    body = "".join(blocks) or '<p class="ok">✓ Nenhuma vulnerabilidade conhecida encontrada.</p>'
    return f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<title>Relatório vigia</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#222}}
h1{{margin-bottom:.2rem}} .meta{{color:#666}} .cards{{display:flex;gap:1rem;margin:1.5rem 0}}
.card{{border-left:5px solid;padding:.6rem 1rem;background:#fafafa;min-width:110px}}
.card b{{font-size:1.8rem;display:block}} section{{border:1px solid #e0e0e0;border-radius:8px;padding:0 1rem 1rem;margin:1rem 0}}
table{{border-collapse:collapse;width:100%}} td,th{{text-align:left;padding:.4rem;border-top:1px solid #eee;vertical-align:top}}
.sev{{color:#fff;padding:2px 8px;border-radius:4px;font-size:.8rem;white-space:nowrap}} small{{color:#777;font-weight:normal}}
.ok{{color:#2e7d32;font-size:1.2rem}}
</style></head><body>
<h1>Relatório de vulnerabilidades</h1>
<p class="meta">{e(str(result.root))} · {len(result.dependencies)} dependências · {len(result.findings)} vulnerabilidades · vigia {__version__} · dados: OSV.dev</p>
<div class="cards">{cards}</div>{body}</body></html>"""


def to_markdown(result: ScanResult, threshold: str = "low") -> str:
    """Resumo para o GITHUB_STEP_SUMMARY."""
    shown = [f for f in result.findings if passes(f.severity, threshold)]
    counts = _counts(shown)
    icon = {"critical": "🟣", "high": "🔴", "medium": "🟠", "low": "🔵", "unknown": "⚪"}
    out = ["## 🛡️ vigia — vulnerabilidades em dependências", ""]
    out.append(f"**{len(result.dependencies)}** dependências analisadas em "
               f"{len(result.manifests)} arquivo(s).")
    out.append("")
    if not shown:
        out.append("✅ **Nenhuma vulnerabilidade conhecida encontrada.**")
    else:
        out.append("| " + " | ".join(f"{icon[l]} {_LABEL[l].title()}" for l in reversed(LEVELS)) + " |")
        out.append("|" + "---|" * len(LEVELS))
        out.append("| " + " | ".join(str(counts[l]) for l in reversed(LEVELS)) + " |")
        out += ["", "### Correções recomendadas", "",
                "| Pacote | Versão atual | Atualizar para | Problemas | Pior severidade | Arquivo |",
                "|---|---|---|---|---|---|"]
        for r in result.remediations:
            fs = [f for f in r.fixes if f in shown]
            if not fs:
                continue
            worst = max(fs, key=lambda f: LEVELS.index(f.severity)).severity
            out.append(f"| `{r.dep.name}` | {r.dep.version} | {f'**{r.upgrade_to}**' if r.upgrade_to else '—'} "
                       f"| {len(fs)} | {icon[worst]} {_LABEL[worst].title()} | `{r.dep.source}` |")
        out += ["", "<details><summary>Todas as vulnerabilidades</summary>", "",
                "| Severidade | ID | Pacote | Descrição | Corrigido em |", "|---|---|---|---|---|"]
        for f in shown[:500]:
            score = f" {f.score:.1f}" if f.score is not None else ""
            summary = (f.summary or "").replace("|", "\\|")
            out.append(f"| {icon[f.severity]} {_LABEL[f.severity].title()}{score} | [{f.id}]({f.url}) "
                       f"| `{f.dep.name}@{f.dep.version}` | {summary} | {', '.join(f.fixed_in[-3:]) or '—'} |")
        out += ["", "</details>"]
    if result.ignored:
        out.append(f"\n_{len(result.ignored)} vulnerabilidade(s) ignorada(s) via `.vigiaignore`._")
    for h in result.hints:
        out.append(f"\n> {h}")
    return "\n".join(out) + "\n"


def _gh_escape(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def to_github_annotations(result: ScanResult, threshold: str = "low") -> str:
    """Comandos de workflow: aparecem como anotações no PR e na execução. Uma por pacote."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "notice", "unknown": "notice"}
    lines = []
    for r in result.remediations:
        fs = [f for f in r.fixes if passes(f.severity, threshold)]
        if not fs:
            continue
        worst = max(fs, key=lambda f: LEVELS.index(f.severity)).severity
        title = f"{r.dep.name}@{r.dep.version}: {len(fs)} vulnerabilidade(s)"
        body = (f"Atualize para {r.upgrade_to}." if r.upgrade_to else "Sem versão corrigida.") + "\n" + \
            "\n".join(f"[{_LABEL[f.severity]}] {f.id} — {f.summary}" for f in fs[:10])
        if len(fs) > 10:
            body += f"\n… e mais {len(fs) - 10}"
        lines.append(f"::{level[worst]} file={r.dep.source},line=1,title={_gh_escape(title).replace(',', '%2C')}"
                     f"::{_gh_escape(body)}")
    return "\n".join(lines)
