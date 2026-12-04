# vigia

Analisador de vulnerabilidades no estilo do Snyk: dependências (`vigia test`, como o `snyk test`) e
código-fonte (`vigia code`, como o `snyk code test`, usando o Semgrep).
A severidade segue as mesmas regras do Snyk — veja o [de-para de severidade](docs/severidade.md).

## Dependências

Lê os lockfiles do projeto, consulta a base pública **[OSV.dev](https://osv.dev)** (que agrega GitHub Advisories,
PyPA, RustSec, Go Vulndb, RubySec etc.) e mostra o que está vulnerável, a severidade (CVSS) e para qual versão atualizar.

Sem dependências externas — só Python 3.11+ (a análise de código usa o Semgrep).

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

## Análise de código (SAST)

```bash
pipx install semgrep                         # uma vez
vigia code                                   # analisa a pasta atual
vigia code src --config p/python --config p/secrets
vigia code --severity-threshold high --sarif-file-output vigia-code.sarif
```

Usa as regras públicas do Semgrep (padrão `p/default`, que cobre Python, JS/TS, Java, Go, Ruby, PHP, C#…) e
traduz para a escala do Snyk Code: **alta / média / baixa** (não existe crítica para código) e tudo em arquivo
ou pasta com `test` no caminho vira **baixa**. Achados repetidos da mesma linha (várias regras para o mesmo
problema) são agrupados.

Em PR, para olhar só o que mudou (como a checagem de PR do Snyk), use `--baseline-ref`: só aparecem os
problemas **introduzidos** desde o ponto em que a branch saiu dessa referência (exige git sem mudanças pendentes):

```bash
vigia code --baseline-ref origin/develop
```

Para ignorar, use comentários `# nosemgrep` no código ou linhas `code:<regra>` / `code:<regra>:<arquivo>` no
`.vigiaignore`.

## Plano de correção e dependências transitivas

O vigia monta o grafo de dependências a partir do lockfile (npm, poetry, uv, Cargo, composer) e, para cada
pacote vulnerável, mostra **quem o introduziu** (`express@4.17.1 › qs@6.7.0`). No npm ele também consulta o
registro para achar a **menor versão do pacote direto que já traz a correção** — preferindo não mudar a major —
e consolida tudo num plano, como o Snyk:

```
Plano de correção
  1. Atualize express 4.17.1 → 4.22.3 — corrige 12, pior: alta (inclui body-parser@1.19.0, qs@6.7.0, …)
  2. Atualize lodash 4.17.15 → 4.18.0 — corrige 5, pior: alta
  Transitivas que nenhum upgrade direto resolve:
    • qs@6.7.0 (via express@4.17.1) — precisa de 6.16.1, 1 vuln.
    npm: force com "overrides" no package.json:
      "overrides": { "qs": "^6.16.1" }
```

O critério é conservador: uma versão do pai só "corrige" se a *menor* versão que o intervalo dela aceita para
a dependência já estiver corrigida. Use `--no-parent-upgrades` para não consultar o registro do npm.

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
- **Anotações** em cada arquivo de dependências afetado e **na linha exata** de cada problema de código (visíveis no PR);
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
| `code` | `true` | roda também a análise de código (Semgrep; não roda em runners Windows) |
| `code-config` | `p/default` | regras do Semgrep, separadas por espaço |
| `code-baseline` | `auto` | `auto`: em `pull_request`, o código só reprova pelo que **o PR introduziu** (compara com a branch de destino); fora de PR analisa tudo. `none`: sempre tudo. Ou uma referência git. Use checkout com `fetch-depth: 0` |
| `semgrep-version` | mais recente | fixa a versão do Semgrep |
| `upload-sarif` | `false` | envia para Security › Code scanning* |

\* Code scanning exige `permissions: { security-events: write }` no job e, em repositório privado, GitHub Advanced Security.

### Saídas

`vulnerabilities`, `critical`, `high`, `exit-code`, `code-issues`, `code-exit-code`, `sarif-file` — por exemplo, para só avisar sem bloquear:

```yaml
      - id: vigia
        uses: guriosam/vigia@v1
        with: { fail-on: none }
      - if: steps.vigia.outputs.critical != '0'
        run: echo "::warning::${{ steps.vigia.outputs.critical }} vulnerabilidades críticas"
```

### Repositórios privados e de organizações

O vigia é público, então qualquer repositório (inclusive privado ou de organização) pode usar `guriosam/vigia@v1`.
Em runners self-hosted, o runner precisa de Python 3.11+ (ou acesso para o `setup-python` instalar) e de acesso
à internet (OSV.dev, registro do npm e PyPI para instalar o Semgrep).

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
- Sugestão de upgrade do pacote pai só no npm (até 3 níveis). Nos outros ecossistemas o caminho "introduzido por"
  aparece, mas a recomendação é fixar a transitiva.
- `requirements.txt`, `Pipfile.lock`, `go.mod`, `Gemfile.lock` e `pom.xml` não trazem o grafo, então não há caminho.
- A análise de código depende das regras públicas do Semgrep (CE): não tem a análise entre arquivos nem a
  noção de "fonte direta" do Snyk Code. Sem análise de containers, IaC nem monitoramento contínuo.
- Registros do Go Vulndb sem GHSA equivalente aparecem como `SEM NOTA` (a base oficial do Go não atribui severidade).

## Testes

```bash
python3 -m unittest discover -s tests
```
