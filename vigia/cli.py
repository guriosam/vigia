"""Interface de linha de comando: `vigia test [caminho]`."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__, report
from .osv import OSVError
from .pyresolve import ResolveError
from .scanner import apply_baseline, scan
from .severity import passes

# Códigos de saída no mesmo espírito do `snyk test`
EXIT_OK, EXIT_VULNS, EXIT_ERROR, EXIT_NO_MANIFEST = 0, 1, 2, 3


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vigia", description="Analisador de vulnerabilidades em dependências (dados do OSV.dev).")
    p.add_argument("--version", action="version", version=f"vigia {__version__}")
    sub = p.add_subparsers(dest="command")
    t = sub.add_parser("test", help="analisa um projeto (pasta ou lockfile)")
    t.add_argument("path", nargs="?", default=".", help="pasta do projeto ou arquivo de lock (padrão: .)")
    t.add_argument("--severity-threshold", choices=["low", "medium", "high", "critical"], default="low",
                   help="só reporta (e falha) a partir dessa severidade")
    t.add_argument("--dev", action="store_true", help="inclui dependências de desenvolvimento")
    t.add_argument("--json", action="store_true", help="imprime o resultado em JSON")
    t.add_argument("--json-file-output", metavar="ARQ", help="salva o JSON em arquivo")
    t.add_argument("--sarif-file-output", metavar="ARQ", help="salva SARIF (GitHub Code Scanning)")
    t.add_argument("--html-file-output", metavar="ARQ", help="salva relatório HTML")
    t.add_argument("--markdown-file-output", metavar="ARQ", help="salva resumo em Markdown (ex.: $GITHUB_STEP_SUMMARY)")
    t.add_argument("--github-annotations", action="store_true",
                   help="emite anotações do GitHub Actions (aparecem no PR)")
    t.add_argument("--ignore-file", metavar="ARQ", help="arquivo de exceções (padrão: <projeto>/.vigiaignore)")
    t.add_argument("--no-parent-upgrades", action="store_true",
                   help="não consulta o registro do npm para sugerir upgrade do pacote pai")
    t.add_argument("--python-env", action="append", metavar="CAMINHO", default=[],
                   help="analisa os pacotes instalados num ambiente Python: pasta do venv, site-packages ou "
                        "executável python (como o Snyk faz com requirements.txt). Pode repetir")
    t.add_argument("--no-resolve", action="store_true",
                   help="não resolve requirements*.txt/pyproject.toml com o pip: usa só as versões fixadas com ==")
    t.add_argument("--resolver-python", metavar="PYTHON",
                   help="Python (com pip 22.2+) usado para resolver; padrão: $VIGIA_PYTHON ou o que roda o vigia")
    t.add_argument("--baseline-ref", metavar="REF",
                   help="só conta vulnerabilidades que não existiam em REF (ex.: origin/develop), como a checagem "
                        "de PR do Snyk; as que já existiam aparecem como pré-existentes")
    t.add_argument("--no-cache", action="store_true", help="não usa o cache local de vulnerabilidades")
    t.add_argument("--no-color", action="store_true", help="desativa cores")
    t.add_argument("--fail-on", choices=["all", "upgradable", "none"], default="all",
                   help="quando sair com código 1: qualquer vuln, só as corrigíveis, ou nunca")
    k = sub.add_parser("code", help="analisa o código-fonte (SAST) com o Semgrep")
    k.add_argument("path", nargs="?", default=".", help="pasta ou arquivo (padrão: .)")
    k.add_argument("--config", action="append", metavar="REGRAS",
                   help="regras do Semgrep (padrão: p/default). Pode repetir: --config p/python --config p/secrets")
    k.add_argument("--severity-threshold", choices=["low", "medium", "high", "critical"], default="low",
                   help="como no Snyk Code, não existe crítica: 'critical' não reporta nada")
    k.add_argument("--json", action="store_true")
    k.add_argument("--json-file-output", metavar="ARQ")
    k.add_argument("--sarif-file-output", metavar="ARQ")
    k.add_argument("--markdown-file-output", metavar="ARQ")
    k.add_argument("--github-annotations", action="store_true")
    k.add_argument("--ignore-file", metavar="ARQ")
    k.add_argument("--no-color", action="store_true")
    k.add_argument("--fail-on", choices=["all", "none"], default="all")
    k.add_argument("--no-vigia-rules", action="store_true",
                   help="não soma as regras do próprio vigia (segredos no código, como o Snyk Code acusa)")
    k.add_argument("--baseline-ref", metavar="REF",
                   help="só reporta problemas introduzidos desde REF (ex.: origin/develop), como a checagem de PR do Snyk")
    return p


def _write(path: str, content: str) -> None:
    mode = "a" if path == os.environ.get("GITHUB_STEP_SUMMARY") else "w"
    with open(path, mode, encoding="utf-8") as fh:
        fh.write(content)


def main_code(args) -> int:
    from . import code_report
    from .code import SemgrepError, scan_code
    from .severity import passes

    target = Path(args.path)
    if not target.exists():
        print(f"Caminho não encontrado: {target}", file=sys.stderr)
        return EXIT_ERROR
    color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    progress = (lambda m: None) if args.json else (lambda m: print(m, file=sys.stderr))
    try:
        result = scan_code(target, args.config, Path(args.ignore_file) if args.ignore_file else None, progress,
                           baseline_ref=args.baseline_ref, vigia_rules=not args.no_vigia_rules)
    except SemgrepError as e:
        print(f"Erro: {e}", file=sys.stderr)
        return EXIT_ERROR
    result.findings = [f for f in result.findings if passes(f.severity, args.severity_threshold)]
    print(code_report.to_json(result) if args.json else code_report.text(result, color, args.severity_threshold))
    if args.github_annotations and (ann := code_report.to_github_annotations(result, args.severity_threshold)):
        print(ann)
    for opt, fn in ((args.json_file_output, code_report.to_json), (args.sarif_file_output, code_report.to_sarif),
                    (args.markdown_file_output, lambda r: code_report.to_markdown(r, args.severity_threshold))):
        if opt:
            _write(opt, fn(result))
            progress(f"Relatório salvo em {opt}")
    if args.fail_on == "none":
        return EXIT_OK
    return EXIT_VULNS if result.findings else EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "code":
        return main_code(args)
    if args.command != "test":
        build_parser().print_help()
        return EXIT_ERROR

    target = Path(args.path)
    if not target.exists():
        print(f"Caminho não encontrado: {target}", file=sys.stderr)
        return EXIT_ERROR
    color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    quiet = args.json
    progress = (lambda m: None) if quiet else (lambda m: print(m, file=sys.stderr))

    ignore = Path(args.ignore_file).resolve() if args.ignore_file else (
        (target if target.is_dir() else target.parent).resolve() / ".vigiaignore")
    opts = dict(include_dev=args.dev, use_cache=not args.no_cache, ignore_file=ignore,
                parent_upgrades=not args.no_parent_upgrades, resolve_python=not args.no_resolve,
                resolver=args.resolver_python)
    try:
        result = scan(target, progress=progress, python_envs=[Path(e) for e in args.python_env], **opts)
        if args.baseline_ref and (result.manifests or result.environments):
            try:
                apply_baseline(result, target, args.baseline_ref, progress, **opts)
            except ResolveError as e:
                # sem baseline o resultado fica mais rígido (tudo conta), nunca mais frouxo
                result.hints.insert(0, f"⚠ Sem comparação com {args.baseline_ref} ({e}): "
                                       "todas as vulnerabilidades contam.")
    except (OSVError, ResolveError) as e:
        print(f"Erro: {e}", file=sys.stderr)
        return EXIT_ERROR

    if not result.manifests and not result.environments:
        print("Nenhum arquivo de dependências suportado encontrado "
              "(package-lock.json, yarn.lock, pnpm-lock.yaml, requirements.txt, poetry.lock, Pipfile.lock, "
              "uv.lock, go.mod, Cargo.lock, composer.lock, Gemfile.lock, pom.xml, gradle.lockfile, "
              "packages.lock.json).", file=sys.stderr)
        for h in result.hints:
            print(f"Dica: {h}", file=sys.stderr)
        return EXIT_NO_MANIFEST

    result.findings = [f for f in result.findings if passes(f.severity, args.severity_threshold)]
    result.preexisting = [f for f in result.preexisting if passes(f.severity, args.severity_threshold)]

    if args.json:
        print(report.to_json(result))
    else:
        print(report.text(result, color=color, threshold=args.severity_threshold))
    if args.github_annotations and (ann := report.to_github_annotations(result, args.severity_threshold)):
        print(ann)
    for opt, fn in ((args.json_file_output, report.to_json), (args.sarif_file_output, report.to_sarif),
                    (args.html_file_output, report.to_html),
                    (args.markdown_file_output, lambda r: report.to_markdown(r, args.severity_threshold))):
        if opt:
            _write(opt, fn(result))
            progress(f"Relatório salvo em {opt}")

    if args.fail_on == "none":
        return EXIT_OK
    failing = [f for f in result.findings if args.fail_on == "all" or f.recommended_fix]
    return EXIT_VULNS if failing else EXIT_OK
