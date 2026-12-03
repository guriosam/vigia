# De-para de severidade: Snyk ↔ vigia

Como o Snyk classifica criticidade e como o vigia reproduz cada regra.
Fontes no fim do documento (documentação oficial do Snyk, consultada em dez/2026).

## 1. Dependências — Snyk Open Source ↔ `vigia test`

O Snyk converte a **nota base CVSS** em nível por faixas fixas. O vigia usa exatamente as mesmas faixas:

| Nota CVSS (base) | Snyk | vigia |
|---|---|---|
| 9.0 – 10.0 | Critical | **Crítica** (`critical`) |
| 7.0 – 8.9 | High | **Alta** (`high`) |
| 4.0 – 6.9 | Medium | **Média** (`medium`) |
| 0.0 – 3.9 | Low | **Baixa** (`low`) |
| sem nota e sem rótulo | — (o Snyk sempre atribui uma) | **Sem nota** (`unknown`) |

### Qual nota é usada

| Situação | Snyk | vigia |
|---|---|---|
| Existe vetor CVSS **v4.0** | Usa a nota base v4.0 | Usa o rótulo do advisory (o GitHub deriva o rótulo da nota v4) — fonte `CVSS 4.0` |
| Só vetor CVSS **v3.x** | Usa a nota base v3.1 | Calcula a nota v3.x e aplica as faixas acima — fonte `CVSS 3.x` |
| Só rótulo (sem vetor) | — | Usa o rótulo: GHSA `LOW/MODERATE/HIGH/CRITICAL` → baixa/média/alta/crítica — fonte `advisory` |
| Nenhum dado (ex.: parte do Go Vulndb) | — | Procura o GHSA equivalente pelo alias; se não houver, `sem nota` |

A fonte aparece no JSON (`severitySource`) e, no terminal, a nota só é exibida quando foi ela que definiu o nível
(`[ALTA 7.5]` = CVSS 3.x; `[CRÍTICA · CVSS 4]` = rótulo derivado do v4).

### Por que um mesmo CVE pode ter nível diferente no Snyk e no vigia

- **Vetor diferente:** o Snyk tem equipe própria que publica *o seu* vetor CVSS para cada falha (a própria
  documentação diz que diferenças em relação ao NVD são "normais e esperadas"). O vigia usa os vetores públicos
  do OSV.dev (GitHub Advisory, PyPA, RustSec, Go…). Quando os vetores diferem, o nível pode diferir.
- **Linux em containers:** o Snyk Container segue o ranking do NVD/distribuição — o vigia não analisa containers.
- **Temporal / maturidade de exploit:** no Snyk isso **não muda o nível**, só o Priority Score (ver seção 4).
  No vigia também não muda o nível.

## 2. Código — Snyk Code ↔ `vigia code` (Semgrep)

O Snyk Code **não usa CVSS** e **não tem nível Crítico**: só Alta, Média e Baixa, definidos por regra/CWE pela
equipe do Snyk. O vigia usa o motor e as regras do Semgrep e converte a severidade de cada regra:

| Severidade da regra no Semgrep | vigia | equivalente no Snyk Code |
|---|---|---|
| `ERROR`, `CRITICAL`, `HIGH` | **Alta** | High |
| `WARNING`, `MEDIUM` | **Média** | Medium |
| `INFO`, `LOW`, `INVENTORY`, `EXPERIMENT` | **Baixa** | Low |
| arquivo/pasta com `test` no caminho | **Baixa** (sempre) | Low (regra explícita do Snyk Code) |
| — | nunca Crítica | o Snyk Code não usa Critical |

Exemplos que o Snyk documenta e como ficam no vigia:

| CWE | Regra do Snyk Code | vigia (Semgrep `p/default`) |
|---|---|---|
| CWE-22 Path Traversal | teste → Low; fonte direta → High; senão → Low | segue a severidade da regra que disparou (`ERROR` → Alta, `WARNING` → Média); em teste → Baixa |
| CWE-601 Open Redirect | teste → Low; fonte direta → Medium | `express-open-redirect` é `WARNING` → Média (verificado no exemplo); em teste → Baixa |

Diferença conhecida: o Snyk rebaixa achados cuja entrada **não vem de uma fonte direta** (ex.: CWE-22 → Low).
O Semgrep não expõe essa informação de forma uniforme; o vigia mostra a **confiança** da regra
(`confiança high/medium/low`) para ajudar nessa triagem.

Achados da mesma linha que descrevem o mesmo problema (mesma classe de vulnerabilidade, mesma CWE ou mesma regra)
são agrupados num só — como o Snyk mostra uma issue por problema.

## 3. Limiar (`--severity-threshold`)

Mesma semântica do Snyk CLI: reporta (e falha) só a partir do nível informado.

| `--severity-threshold` | `vigia test` inclui | `vigia code` inclui |
|---|---|---|
| `low` (padrão) | baixa, média, alta, crítica **e sem nota** | baixa, média, alta |
| `medium` | média, alta, crítica | média, alta |
| `high` | alta, crítica | alta |
| `critical` | crítica | nada (como no Snyk Code, não há crítica em código) |

## 4. Priority Score e Risk Score do Snyk (sem equivalente)

O Snyk tem duas notas **de priorização**, separadas do nível de severidade:

- **Priority Score** (0–1000): modelo aditivo e proprietário. No Open Source soma severidade (CVSS base),
  maturidade de exploit, alcançabilidade (reachability), se há correção, idade da falha, menções em redes
  sociais e se o pacote é malicioso. No Snyk Code soma severidade (até 500 pontos), ocorrências no projeto
  (até 100) e no arquivo (até 100), ocorrência em projetos da comunidade (até 100), e desconta 100 para
  regras em beta/teste.
- **Risk Score** (0–1000): impacto × probabilidade de exploração (Open Source e Container).

A documentação diz que nenhuma das duas tem faixas: **não existe conversão de score para Crítica/Alta/Média/Baixa**.
O vigia não calcula essas notas; ordena por nível, depois pela nota CVSS e, no plano de correção, pela pior
severidade e pela quantidade de falhas corrigidas.

## Fontes

- [Severity levels — Snyk Docs](https://docs.snyk.io/scan-fix-and-prevent/fix/prioritize-issues-for-fixing/severity-levels)
- [Breakdown of Code analysis — Snyk Docs](https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-code/manage-code-vulnerabilities/breakdown-of-code-analysis)
- [Priority Score — Snyk Docs](https://docs.snyk.io/scan-fix-and-prevent/fix/prioritize-issues-for-fixing/priority-score)
- [Priority Score vs Risk Score — Snyk Docs](https://docs.snyk.io/scan-fix-and-prevent/fix/prioritize-issues-for-fixing/priority-score-vs-risk-score)
