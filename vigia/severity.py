"""Cálculo de severidade (CVSS v3.x base score) e normalização de rótulos."""
from __future__ import annotations

import math

LEVELS = ["unknown", "low", "medium", "high", "critical"]
RANK = {name: i for i, name in enumerate(LEVELS)}

_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def passes(level: str, threshold: str) -> bool:
    """Severidade desconhecida só aparece no limiar mínimo ("low")."""
    if level == "unknown":
        return threshold == "low"
    return RANK[level] >= RANK[threshold]


def _roundup(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    try:
        parts = dict(p.split(":", 1) for p in vector.split("/")[1:])
        scope_changed = parts["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[parts["PR"]]
        c, i, a = (_W["CIA"][parts[k]] for k in ("C", "I", "A"))
        iss = 1 - (1 - c) * (1 - i) * (1 - a)
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
        exploit = 8.22 * _W["AV"][parts["AV"]] * _W["AC"][parts["AC"]] * pr * _W["UI"][parts["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploit) if scope_changed else impact + exploit
    return _roundup(min(total, 10))


def level_from_score(score: float) -> str:
    """Faixas do Snyk (iguais às da CVSS): 9.0–10 crítica, 7.0–8.9 alta, 4.0–6.9 média, 0.0–3.9 baixa."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def normalize_label(label: str | None) -> str | None:
    if not label:
        return None
    label = label.strip().lower()
    return {"moderate": "medium", "important": "high"}.get(label, label if label in RANK else None)


def _label_of(vuln: dict) -> str | None:
    label = normalize_label((vuln.get("database_specific") or {}).get("severity"))
    if label:
        return label
    for aff in vuln.get("affected", []):
        for key in ("ecosystem_specific", "database_specific"):
            if label := normalize_label((aff.get(key) or {}).get("severity")):
                return label
    return None


def assess(vuln: dict) -> tuple[str, float | None, str]:
    """Devolve (nível, nota CVSS v3, fonte) de um registro OSV, seguindo a regra do Snyk.

    O Snyk usa a nota base CVSS v4.0 quando existe vetor v4 e a v3.1 nos demais casos, e converte a nota
    em nível pelas faixas fixas acima. Aqui:
      1. vetor CVSS v4 presente  -> nível do advisory (o GitHub deriva o rótulo da nota v4);
      2. vetor CVSS v3.x         -> nota calculada aqui e convertida pelas faixas do Snyk;
      3. só rótulo do advisory   -> o rótulo (GHSA: LOW/MODERATE/HIGH/CRITICAL);
      4. nada                    -> "unknown" (aparece como "sem nota").
    """
    sev = vuln.get("severity", [])
    v3 = None
    for item in sev:
        if item.get("type", "").startswith("CVSS_V3") and (s3 := cvss3_score(item.get("score", ""))) is not None:
            v3 = s3
            break
    has_v4 = any(item.get("type") == "CVSS_V4" for item in sev)
    label = _label_of(vuln)
    if has_v4 and label:
        return label, v3, "CVSS 4.0"
    if v3 is not None:
        return level_from_score(v3), v3, "CVSS 3.x"
    if label:
        return label, None, "advisory"
    return "unknown", None, "—"
