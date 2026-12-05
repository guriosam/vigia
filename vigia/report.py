"""Saídas: terminal (texto colorido), JSON, SARIF (GitHub Code Scanning) e HTML."""
from __future__ import annotations

import html
import json
from pathlib import Path
from collections import Counter

from . import __version__
from .scanner import Finding, PlanItem, Remediation, ScanResult, upgrade_plan
from .severity import LEVELS, passes

_COLORS = {"critical": "\033[1;35m", "high": "\033[1;31m", "medium": "\033[33m",
           "low": "\033[36m", "unknown": "\033[37m"}
_LABEL = {"critical": "CRÍTICA", "high": "ALTA", "medium": "MÉDIA", "low": "BAIXA", "unknown": "SEM NOTA"}
BOLD, DIM, GREEN, RESET = "\033[1m", "\033[2m", "\033[32m", "\033[0m"


def _score_txt(f: Finding) -> str:
    """Nota exibida ao lado do nível: só quando foi ela que definiu o nível (regra do Snyk)."""
    if f.severity_source == "CVSS 3.x" and f.score is not None:
        return f" {f.score:.1f}"
    if f.severity_source == "CVSS 4.0":
        return " · CVSS 4"
    return ""


def _counts(findings: list[Finding]) -> Counter:
    return Counter(f.severity for f in findings)


def text(result: ScanResult, color: bool = True, threshold: str = "low") -> str:
    c = (lambda code, s: f"{code}{s}{RESET}") if color else (lambda code, s: s)
    lines = [c(BOLD, f"vigia {__version__} — análise de dependências"), ""]
    lines.append(f"Alvo: {result.root}")
    if result.manifests:
        lines.append("Arquivos analisados: " + ", ".join(str(m.relative_to(
            result.root if result.root.is_dir() else result.root.parent)) for m in result.manifests))
    if result.environments:
        lines.append("Ambientes Python analisados: " + ", ".join(result.environments))
    lines.append(f"Dependências testadas: {len(result.dependencies)}")
    if result.baseline:
        lines.append(f"Só vulnerabilidades introduzidas desde {result.baseline[:10]}: "
                     f"{len(result.preexisting)} já existiam lá e não contam.")
    lines.append("")

    shown = [f for f in result.findings if passes(f.severity, threshold)]
    for rem in result.remediations:
        fs = [f for f in rem.fixes if f in shown]
        if not fs:
            continue
        dep = rem.dep
        tag = "" if dep.direct is None else (" (direta)" if dep.direct else " (transitiva)")
        if rem.upgrade_to and dep.via:
            head = f"{dep.name}@{dep.version}: {len(fs)} problema(s), corrigido(s) até {rem.upgrade_to}"
        elif rem.upgrade_to:
            head = f"Atualize {dep.name}@{dep.version} → {rem.upgrade_to} para corrigir {len(fs)} problema(s)"
        else:
            head = f"{dep.name}@{dep.version}: {len(fs)} problema(s) sem versão corrigida disponível"
        lines.append(c(BOLD, head) + c(DIM, f"  [{dep.ecosystem} · {dep.source}{tag}]"))
        if dep.via:
            lines.append(c(DIM, f"  introduzido por: {' › '.join(dep.via)} › {dep.name}@{dep.version}"))
        if rem.parent_upgrade:
            top, cur, pv, covered, total = rem.parent_upgrade
            lines.append(c(DIM, f"  ↳ atualizar {top} {cur} → {pv} corrige {len(covered)} de {total}"))
        for f in fs:
            score = _score_txt(f)
            sev = c(_COLORS[f.severity], f"✗ [{_LABEL[f.severity]}{score}]")
            lines.append(f"  {sev} {f.summary or f.id}")
            extra = f"{f.id}" + (f" ({', '.join(a for a in f.aliases if a.startswith('CVE-'))})"
                                 if any(a.startswith("CVE-") for a in f.aliases) else "")
            fix = f"corrigido em {', '.join(f.fixed_in[-3:])}" if f.fixed_in else "sem correção publicada"
            lines.append(c(DIM, f"      {extra} · {fix} · {f.url}"))
        lines.append("")

    plan, leftovers = _plan(result, shown)
    if plan or leftovers:
        lines.append(c(BOLD, "Plano de correção"))
        for n, it in enumerate(plan, 1):
            lines.append("  " + _plan_line(n, it, c))
        if leftovers:
            lines.append(c(BOLD, "  Transitivas que nenhum upgrade direto resolve:"))
            for r in leftovers:
                need = f"precisa de {r.upgrade_to}" if r.upgrade_to else "sem correção publicada"
                lines.append(f"    • {r.dep.name}@{r.dep.version} (via {' › '.join(r.dep.via)}) — {need}, "
                             f"{len(r.fixes)} vuln.")
            for hint in _pin_hints(leftovers):
                lines.append(c(DIM, "    " + hint.replace("\n", "\n    ")))
        lines.append("")

    counts = _counts(shown)
    if shown:
        parts = [c(_COLORS[l], f"{counts[l]} {_LABEL[l].lower()}") for l in reversed(LEVELS) if counts[l]]
        pkgs = len({f.dep for f in shown})
        lines.append(c(BOLD, f"Encontradas {len(shown)} vulnerabilidades em {pkgs} pacotes: ") + ", ".join(parts))
        fixable = sum(1 for f in shown if f.recommended_fix)
        lines.append(f"{fixable} de {len(shown)} têm correção disponível por atualização.")
    elif result.dependencies:
        lines.append(c(GREEN, "✓ Nenhuma vulnerabilidade nova." if result.baseline and result.preexisting
                       else "✓ Nenhuma vulnerabilidade conhecida encontrada."))
    if result.ignored:
        lines.append(c(DIM, f"{len(result.ignored)} vulnerabilidade(s) ignorada(s) via .vigiaignore."))
    for h in result.hints:
        lines.append(c(DIM, f"Dica: {h}"))
    for e in result.errors:
        lines.append(c(_COLORS["high"], f"Erro: {e}"))
    return "\n".join(lines)


def _plan(result: ScanResult, shown: list[Finding]) -> tuple[list[PlanItem], list[Remediation]]:
    plan, leftovers = upgrade_plan(result)
    keep = {id(f) for f in shown}
    for it in plan:
        it.findings = [f for f in it.findings if id(f) in keep]
    for r in leftovers:
        r.fixes = [f for f in r.fixes if id(f) in keep]
    return [i for i in plan if i.findings], [r for r in leftovers if r.fixes]


def _plan_line(n: int, it: PlanItem, c=lambda code, s: s) -> str:
    worst = max(it.findings, key=lambda f: LEVELS.index(f.severity)).severity
    if it.target:
        head = f"{n}. Atualize {it.package} {it.current} → {it.target}"
    else:
        head = f"{n}. {it.package} {it.current}: sem versão corrigida"
    extra = f" (inclui {', '.join(sorted(it.via_transitive))})" if it.via_transitive else ""
    major = c(_COLORS["medium"], "  ⚠ muda a versão major") if it.major_bump else ""
    return (c(BOLD, head) + f" — corrige {len(it.findings)}, pior: "
            + c(_COLORS[worst], _LABEL[worst].lower()) + extra + c(DIM, f"  [{it.source}]") + major)


def _pin_hints(leftovers: list[Remediation]) -> list[str]:
    hints = []
    npm = {r.dep.name: r.upgrade_to for r in leftovers if r.dep.ecosystem == "npm" and r.upgrade_to}
    if npm:
        body = ", ".join(f'"{k}": "^{v}"' for k, v in sorted(npm.items()))
        hints.append(f'npm: force com "overrides" no package.json (yarn: "resolutions"; pnpm: '
                     f'"pnpm.overrides"):\n  "overrides": {{ {body} }}')
    py = {r.dep.name: r.upgrade_to for r in leftovers if r.dep.ecosystem == "PyPI" and r.upgrade_to}
    if py:
        hints.append("Python: adicione as transitivas como dependência direta (ou em constraints): "
                     + ", ".join(f"{k}>={v}" for k, v in sorted(py.items())))
    return hints


def _finding_dict(f: Finding) -> dict:
    return {
        "id": f.id, "aliases": f.aliases, "title": f.summary, "severity": f.severity, "cvssScore": f.score, "severitySource": f.severity_source,
        "package": f.dep.name, "version": f.dep.version, "ecosystem": f.dep.ecosystem,
        "from": f.dep.source, "direct": f.dep.direct, "via": list(f.dep.via), "fixedIn": f.fixed_in,
        "recommendedFix": f.recommended_fix, "cwe": f.cwes, "url": f.url,
    }


def to_json(result: ScanResult) -> str:
    counts = _counts(result.findings)
    plan, leftovers = _plan(result, result.findings)
    return json.dumps({
        "tool": {"name": "vigia", "version": __version__},
        "target": str(result.root),
        "ok": not result.findings,
        "dependencyCount": len(result.dependencies),
        "manifests": [str(m) for m in result.manifests],
        "environments": result.environments,
        "baseline": result.baseline,
        "preexisting": [_finding_dict(f) for f in result.preexisting],
        "summary": {l: counts[l] for l in reversed(LEVELS)},
        "vulnerabilities": [_finding_dict(f) for f in result.findings],
        "remediation": [{"package": r.dep.name, "from": r.dep.version, "upgradeTo": r.upgrade_to,
                         "via": list(r.dep.via),
                         "parentUpgrade": ({"package": r.parent_upgrade[0], "from": r.parent_upgrade[1],
                                            "to": r.parent_upgrade[2], "fixes": list(r.parent_upgrade[3])}
                                           if r.parent_upgrade else None),
                         "fixes": [f.id for f in r.fixes], "file": r.dep.source} for r in result.remediations],
        "upgradePlan": [{"package": i.package, "from": i.current, "to": i.target, "file": i.source,
                         "ecosystem": i.ecosystem, "majorBump": i.major_bump,
                         "fixes": [f.id for f in i.findings], "transitives": sorted(i.via_transitive)}
                        for i in plan],
        "unresolvedTransitives": [{"package": r.dep.name, "version": r.dep.version, "via": list(r.dep.via),
                                   "needs": r.upgrade_to, "fixes": [f.id for f in r.fixes]} for r in leftovers],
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
            f'{_score_txt(f)}</span></td>'
            f'<td><a href="{e(f.url)}">{e(f.id)}</a><br><small>{e(", ".join(a for a in f.aliases if a.startswith("CVE-")))}</small></td>'
            f'<td>{e(f.summary)}</td><td>{e(", ".join(f.fixed_in[-3:]) or "—")}</td></tr>' for f in r.fixes)
        via = (f'<p><small>introduzido por {e(" › ".join(r.dep.via))}'
               + (f' — atualizar {e(r.parent_upgrade[0])} para <code>{e(r.parent_upgrade[2])}</code> corrige '
                  f'{len(r.parent_upgrade[3])} de {r.parent_upgrade[4]}' if r.parent_upgrade else "")
               + '</small></p>') if r.dep.via else ""
        blocks.append(f'<section><h3>{e(r.dep.name)}@{e(r.dep.version)} <small>{e(r.dep.ecosystem)} · '
                      f'{e(r.dep.source)}</small></h3><p>{action} — {len(r.fixes)} problema(s)</p>{via}'
                      f'<table><tr><th>Severidade</th><th>ID</th><th>Descrição</th><th>Corrigido em</th></tr>'
                      f'{rows}</table></section>')
    plan, leftovers = _plan(result, result.findings)
    plan_html = ""
    if plan:
        items = "".join(
            f'<li><b>{e(i.package)}</b> {e(i.current)} → <code>{e(i.target or "—")}</code>'
            f'{" ⚠️ major" if i.major_bump else ""} — corrige {len(i.findings)}'
            f'{f" <small>(inclui {e(chr(44).join(sorted(i.via_transitive)))})</small>" if i.via_transitive else ""}'
            f' <small>{e(i.source)}</small></li>' for i in plan)
        left = "".join(f'<li>{e(r.dep.name)}@{e(r.dep.version)} via {e(" › ".join(r.dep.via))} — precisa de '
                       f'<code>{e(r.upgrade_to or "—")}</code></li>' for r in leftovers)
        plan_html = (f'<section><h2>Plano de correção</h2><ol>{items}</ol>'
                     + (f'<p>Transitivas que nenhum upgrade direto resolve (use overrides):</p><ul>{left}</ul>'
                        if left else "") + '</section>')
    body = plan_html + ("".join(blocks) or '<p class="ok">✓ Nenhuma vulnerabilidade conhecida encontrada.</p>')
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
               f"{len(result.manifests)} arquivo(s)"
               + (f" e {len(result.environments)} ambiente(s) Python ({', '.join(f'`{e}`' for e in result.environments)})"
                  if result.environments else "") + ".")
    if result.baseline:
        pre = _counts(result.preexisting)
        out += ["", f"Só vulnerabilidades introduzidas desde `{result.baseline[:10]}`. "
                    f"**{len(result.preexisting)}** já existiam lá e não contam"
                    + (f" ({', '.join(f'{pre[l]} {_LABEL[l]}' for l in reversed(LEVELS) if pre[l])})" if pre else "")
                    + "."]
    out.append("")
    if not shown:
        out.append("✅ **Nenhuma vulnerabilidade nova.**" if result.baseline and result.preexisting
                   else "✅ **Nenhuma vulnerabilidade conhecida encontrada.**")
    else:
        out.append("| " + " | ".join(f"{icon[l]} {_LABEL[l].title()}" for l in reversed(LEVELS)) + " |")
        out.append("|" + "---|" * len(LEVELS))
        out.append("| " + " | ".join(str(counts[l]) for l in reversed(LEVELS)) + " |")
        plan, leftovers = _plan(result, shown)
        out += ["", "### Plano de correção", "",
                "| # | Atualizar | De | Para | Corrige | Pior severidade | Arquivo |",
                "|---|---|---|---|---|---|---|"]
        for n, it in enumerate(plan, 1):
            worst = max(it.findings, key=lambda f: LEVELS.index(f.severity)).severity
            inc = f"<br><sub>inclui {', '.join(sorted(it.via_transitive))}</sub>" if it.via_transitive else ""
            tgt = (f"**{it.target}**" + (" ⚠️ major" if it.major_bump else "")) if it.target else "—"
            out.append(f"| {n} | `{it.package}`{inc} | {it.current} | {tgt} | {len(it.findings)} "
                       f"| {icon[worst]} {_LABEL[worst].title()} | `{it.source}` |")
        if leftovers:
            out += ["", "**Transitivas que nenhum upgrade direto resolve:**", ""]
            for r in leftovers:
                need = f"precisa de `{r.upgrade_to}`" if r.upgrade_to else "sem correção publicada"
                out.append(f"- `{r.dep.name}@{r.dep.version}` via {' › '.join(r.dep.via)} — {need} "
                           f"({len(r.fixes)} vuln.)")
            for hint in _pin_hints(leftovers):
                first, *rest = hint.split("\n")
                out.append("")
                out.append(first)
                if rest:
                    out += ["```json", *[r.strip() for r in rest], "```"]
        out += ["", "<details><summary>Todas as vulnerabilidades</summary>", "",
                "| Severidade | ID | Pacote | Introduzido por | Descrição | Corrigido em |", "|---|---|---|---|---|---|"]
        for f in shown[:500]:
            score = _score_txt(f)
            summary = (f.summary or "").replace("|", "\\|")
            out.append(f"| {icon[f.severity]} {_LABEL[f.severity].title()}{score} | [{f.id}]({f.url}) "
                       f"| `{f.dep.name}@{f.dep.version}` | {' › '.join(f.dep.via) or 'direta'} | {summary} | {', '.join(f.fixed_in[-3:]) or '—'} |")
        out += ["", "</details>"]
    if result.ignored:
        out.append(f"\n_{len(result.ignored)} vulnerabilidade(s) ignorada(s) via `.vigiaignore`._")
    for h in result.hints:
        out.append(f"\n> {h}")
    return "\n".join(out) + "\n"


def _gh_escape(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def to_github_annotations(result: ScanResult, threshold: str = "low") -> str:
    """Comandos de workflow: aparecem como anotações no PR e na execução. Uma por ação do plano."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "notice", "unknown": "notice"}
    shown = [f for f in result.findings if passes(f.severity, threshold)]
    plan, leftovers = _plan(result, shown)

    def emit(source, findings, title, first_line):
        worst = max(findings, key=lambda f: LEVELS.index(f.severity)).severity
        body = first_line + "\n" + "\n".join(
            f"[{_LABEL[f.severity]}] {f.dep.name}@{f.dep.version} {f.id} — {f.summary}" for f in findings[:10])
        if len(findings) > 10:
            body += f"\n… e mais {len(findings) - 10}"
        # ambiente Python (--python-env) não é arquivo do repo: anotação sem arquivo
        loc = f"file={source},line=1," if Path(source).is_file() else ""
        return (f"::{level[worst]} {loc}title={_gh_escape(title).replace(',', '%2C')}"
                f"::{_gh_escape(body)}")

    # avisos de cobertura (ex.: requirements que não puderam ser resolvidos) também aparecem no PR
    lines = [f"::warning title=vigia - cobertura::{_gh_escape(h[2:])}" for h in result.hints if h.startswith("⚠")]
    for it in plan:
        title = f"{it.package}@{it.current}: {len(it.findings)} vulnerabilidade(s)"
        first = (f"Atualize para {it.target}" + (" (muda a versão major)" if it.major_bump else "") + "."
                 if it.target else "Sem versão corrigida.")
        if it.via_transitive:
            first += f" Corrige também: {', '.join(sorted(it.via_transitive))}."
        lines.append(emit(it.source, it.findings, title, first))
    for r in leftovers:
        title = f"{r.dep.name}@{r.dep.version} (transitiva): {len(r.fixes)} vulnerabilidade(s)"
        first = (f"Introduzida por {' › '.join(r.dep.via)}. Nenhum upgrade direto resolve"
                 + (f"; force {r.upgrade_to} com overrides/resolutions." if r.upgrade_to else "."))
        lines.append(emit(r.dep.source, r.fixes, title, first))
    return "\n".join(lines)
