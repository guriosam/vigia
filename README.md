# vigia

Analisador de vulnerabilidades em dependências (SCA), no estilo do `snyk test`.
Lê os lockfiles do projeto, consulta a base pública **[OSV.dev](https://osv.dev)** (que agrega GitHub Advisories,
PyPA, RustSec, Go Vulndb, RubySec etc.) e mostra o que está vulnerável, a severidade (CVSS) e para qual versão atualizar.

Sem dependências externas — só Python 3.11+.

## Instalação

```bash
cd vigia
pipx install .          # ou: pip install -e .
# ou rode direto, sem instalar:
python3 -m vigia test caminho/do/projeto
```

## Uso

```bash
vigia test                                   # analisa a pasta atual (recursivo)
vigia test ~/projetos/api                    # outra pasta
vigia test package-lock.json                 # um arquivo só
vigia test --severity-threshold high         # só alta/crítica
vigia test --dev                             # inclui dependências de desenvolvimento
vigia test --json > resultado.json
vigia test --html-file-output relatorio.html --sarif-file-output vigia.sarif
vigia test --fail-on upgradable              # só falha se houver correção disponível
```

### Códigos de saída (iguais ao Snyk)

| código | significado |
|---|---|
| 0 | nenhuma vulnerabilidade (acima do limiar) |
| 1 | vulnerabilidades encontradas |
| 2 | erro (rede, caminho inválido…) |
| 3 | nenhum arquivo de dependências suportado |

## Ecossistemas suportados

| Ecossistema | Arquivos |
|---|---|
| npm | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` (v1 e berry), `pnpm-lock.yaml` |
| Python | `requirements*.txt` (só versões fixadas com `==`), `poetry.lock`, `Pipfile.lock`, `uv.lock` |
| Go | `go.mod` |
| Rust | `Cargo.lock` |
| PHP | `composer.lock` |
| Ruby | `Gemfile.lock` |
| Java | `pom.xml` (com `${propriedades}`), `gradle.lockfile` |
| .NET | `packages.lock.json` |

## Ignorando vulnerabilidades (`.vigiaignore`)

Na raiz do projeto, um ID (ou alias, como CVE) por linha, com validade opcional:

```
GHSA-29mw-wpgm-hmr9                    # ReDoS não explorável no nosso uso
CVE-2020-8203 until 2027-03-01         # aceita até a migração
```

## GitHub Actions

Adicione em `.github/workflows/vigia.yml` de qualquer repositório seu:

```yaml
name: Segurança de dependências
on:
  push: { branches: [main] }
  pull_request:
  schedule: [{ cron: "0 9 * * 1" }]   # semanal: pega CVEs novas mesmo sem commits

jobs:
  vigia:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: guriosam/vigia@v1
        with:
          severity-threshold: high
```

O que aparece no GitHub:
- **Resumo da execução** com a tabela de severidades e as correções recomendadas;
- **Anotações** em cada arquivo de dependências afetado (visíveis no PR);
- **Artefato `vigia-report`** com o relatório HTML, JSON e SARIF;
- o job **falha** quando há vulnerabilidade acima do limiar (bloqueia o merge se o check for obrigatório).

### Entradas

| entrada | padrão | descrição |
|---|---|---|
| `path` | `.` | pasta ou arquivo a analisar |
| `severity-threshold` | `low` | `low`, `medium`, `high` ou `critical` |
| `fail-on` | `all` | `all`, `upgradable` (só se houver correção) ou `none` |
| `dev` | `false` | inclui dependências de desenvolvimento |
| `ignore-file` | `<path>/.vigiaignore` | arquivo de exceções |
| `annotations` | `true` | anotações por pacote vulnerável |
| `job-summary` | `true` | resumo em Markdown na execução |
| `upload-report` | `true` | publica HTML/JSON/SARIF como artefato |
| `report-name` | `vigia-report` | nome do artefato (mude se usar a Action 2× no mesmo workflow) |
| `upload-sarif` | `false` | envia para Security › Code scanning* |

\* Code scanning exige `permissions: { security-events: write }` no job e, em repositório privado, GitHub Advanced Security.

### Saídas

`vulnerabilities`, `critical`, `high`, `exit-code`, `sarif-file` — por exemplo, para só avisar sem bloquear:

```yaml
      - id: vigia
        uses: guriosam/vigia@v1
        with: { fail-on: none }
      - if: steps.vigia.outputs.critical != '0'
        run: echo "::warning::${{ steps.vigia.outputs.critical }} vulnerabilidades críticas"
```

### Usando a partir de repositórios privados

Este repositório é privado. Para outros repositórios seus usarem a Action, ele precisa estar com
**Settings › Actions › General › Access → "Accessible from repositories owned by the user"** (já configurado).

## Como funciona

1. `parsers.py` encontra os manifestos (pulando `node_modules`, `.venv`, `vendor`…) e extrai `nome@versão`.
2. `osv.py` manda tudo em lote para `POST /v1/querybatch` e baixa os detalhes de cada ID em paralelo
   (cache de 24h em `~/.cache/vigia`, ou em `$VIGIA_CACHE`).
3. `scanner.py` junta registros duplicados (ex.: `PYSEC-…` e `GHSA-…` da mesma CVE), completa a severidade
   pelo GHSA equivalente quando falta, calcula a menor versão que corrige cada falha e agrupa em
   recomendações de upgrade por pacote.
4. `report.py` gera a saída em texto, JSON, SARIF ou HTML.

## Limitações (comparado ao Snyk)

- Só dependências com versão resolvida: `package.json`/`requirements.txt` sem lockfile ou sem `==` são ignorados.
- Não monta a árvore de dependências: a recomendação é atualizar o pacote vulnerável em si (no Snyk, às vezes
  é o pacote pai). Para transitivas, use `overrides` (npm) / `resolutions` (yarn) ou atualize o pai.
- Sem análise de código-fonte (SAST), de containers, de IaC nem monitoramento contínuo.
- Registros do Go Vulndb sem GHSA equivalente aparecem como `SEM NOTA` (a base oficial do Go não atribui severidade).

## Testes

```bash
python3 -m unittest discover -s tests
```
