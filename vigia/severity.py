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
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "unknown"


def normalize_label(label: str | None) -> str | None:
    if not label:
        return None
    label = label.strip().lower()
    return {"moderate": "medium", "important": "high"}.get(label, label if label in RANK else None)


def assess(vuln: dict) -> tuple[str, float | None]:
    """Devolve (nível, score CVSS) de um registro OSV."""
    score = None
    for sev in vuln.get("severity", []):
        if sev.get("type", "").startswith("CVSS_V3") and (s := cvss3_score(sev.get("score", ""))) is not None:
            score = s
            break
    label = normalize_label((vuln.get("database_specific") or {}).get("severity"))
    if not label:
        for aff in vuln.get("affected", []):
            for key in ("ecosystem_specific", "database_specific"):
                if label := normalize_label((aff.get(key) or {}).get("severity")):
                    break
            if label:
                break
    if label:
        return label, score
    if score is not None:
        return level_from_score(score), score
    return "unknown", None
