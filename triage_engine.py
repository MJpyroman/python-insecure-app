#!/usr/bin/env python3
"""Moteur de triage DevSecOps (SCA Risk Engine).

Priorise les alertes SCA selon la matrice industrielle :

    Score = Contexte (1-3) x Sévérité (1-3) x Exploitabilité (0-3)   ->  0..27

Deux modes :
  * simulation (défaut)   : python3 triage_engine.py
  * production CI/CD      : python3 triage_engine.py --input trivy-report.json \
                                --asset-name python-insecure-app \
                                --asset-context INTERNET_FACING_CRITICAL \
                                [--kev-catalog known_exploited_vulnerabilities.json] \
                                [--unreachable CVE-XXXX-YYYY ...] [--fail-on P0]

Le format du rapport Trivy (JSON natif ou SARIF) est détecté automatiquement.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path

# ---------------------------------------------------------------------------
# Matrice de priorisation (Étape 1)
# ---------------------------------------------------------------------------

ASSET_CONTEXT_WEIGHTS = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_WEIGHTS = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
    "UNKNOWN": 1,
}

EXPLOITABILITY_WEIGHTS = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

# Échelle de priorité et SLA (Étape 2) : (score minimal, priorité, SLA, action)
PRIORITY_SCALE = [
    (18, "🚨 P0", "< 24 Heures",
     "Blocage pipeline immédiat, WAF virtuel ou patch d'extrême urgence."),
    (12, "🔥 P1", "7 Jours",
     "Intégration obligatoire dans le sprint de dev en cours."),
    (6, "⚠️ P2", "30 Jours",
     "Remédiation lors de la prochaine release majeure."),
    (2, "💤 P3", "90 Jours",
     "Traitement lors d'un sprint d'assainissement de dette technique."),
    (0, "✅ P4", "Aucun (Clôturé)",
     "Faux positif ou code non atteignable : ticket archivé avec justification."),
]

PRIORITY_ORDER = ["P0", "P1", "P2", "P3", "P4"]


# ---------------------------------------------------------------------------
# Modèle de données
# ---------------------------------------------------------------------------

@dataclass
class VulnerabilityAlert:
    cve_id: str
    package: str
    installed_version: str
    asset_name: str
    asset_context: str
    severity: str
    cvss_score: float | None
    exploitability: str


@dataclass
class TriageResult:
    alert: VulnerabilityAlert
    context_weight: int
    severity_weight: int
    exploitability_weight: int
    score: int
    priority: str  # libellé affiché, ex. "🚨 P0"
    sla: str
    action: str

    @property
    def priority_code(self) -> str:
        return self.priority.split()[-1]


# ---------------------------------------------------------------------------
# Moteur de scoring
# ---------------------------------------------------------------------------

def severity_weight(severity: str, cvss_score: float | None) -> int:
    """Coefficient de sévérité.

    La matrice est définie sur les plages CVSS : on utilise le score s'il est
    connu, sinon on se rabat sur le libellé de sévérité (Trivy / vendor).
    """
    if cvss_score is not None:
        if cvss_score >= 9.0:
            return 3
        if cvss_score >= 7.0:
            return 2
        return 1
    key = severity.upper()
    if key not in SEVERITY_WEIGHTS:
        raise ValueError(f"Sévérité inconnue : {severity!r}")
    return SEVERITY_WEIGHTS[key]


def evaluate_vulnerability(vuln: VulnerabilityAlert) -> TriageResult:
    """Calcule le score, la priorité, le SLA et l'action d'une alerte."""
    try:
        ctx = ASSET_CONTEXT_WEIGHTS[vuln.asset_context]
    except KeyError:
        raise ValueError(
            f"{vuln.cve_id} : contexte d'actif inconnu {vuln.asset_context!r}"
        ) from None
    try:
        expl = EXPLOITABILITY_WEIGHTS[vuln.exploitability]
    except KeyError:
        raise ValueError(
            f"{vuln.cve_id} : exploitabilité inconnue {vuln.exploitability!r}"
        ) from None
    sev = severity_weight(vuln.severity, vuln.cvss_score)

    score = ctx * sev * expl
    for threshold, priority, sla, action in PRIORITY_SCALE:
        if score >= threshold:
            break
    return TriageResult(vuln, ctx, sev, expl, score, priority, sla, action)


# ---------------------------------------------------------------------------
# Affichage terminal (gère la largeur réelle des emojis)
# ---------------------------------------------------------------------------

def display_width(text: str) -> int:
    width = 0
    for char in text:
        if char == "️":  # sélecteur de variation emoji : le glyphe précédent occupe 2 colonnes
            width += 1
        elif unicodedata.combining(char) or unicodedata.category(char) == "Mn":
            continue
        elif unicodedata.east_asian_width(char) in ("W", "F"):
            width += 2
        else:
            width += 1
    return width


def pad(text: str, width: int) -> str:
    return text + " " * max(0, width - display_width(text))


COLUMNS = [("CVE", 16), ("PACKAGE", 25), ("SCORE", 5), ("PRIORITÉ", 8),
           ("SLA", 15), ("ACTION INDUSTRIELLE", 0)]


def format_row(values: list[str]) -> str:
    cells = [pad(v, w) if w else v for v, (_, w) in zip(values, COLUMNS)]
    return " | ".join(cells)


def run_triage_engine(alerts: list[VulnerabilityAlert]) -> list[TriageResult]:
    """Évalue toutes les alertes, les trie par score décroissant et les affiche."""
    results = [evaluate_vulnerability(a) for a in alerts]
    # Score décroissant, puis CVSS décroissant pour départager les ex aequo.
    results.sort(key=lambda r: (r.score, r.alert.cvss_score or 0.0), reverse=True)

    rows = [
        format_row([
            r.alert.cve_id,
            f"{r.alert.package}@{r.alert.installed_version}",
            str(r.score),
            r.priority,
            r.sla,
            r.action,
        ])
        for r in results
    ]
    header = format_row([name for name, _ in COLUMNS])
    line_width = max(display_width(x) for x in [header, *rows]) if rows else 115

    print("=" * line_width)
    print("🛡️  MOTEUR DE TRIAGE AUTOMATISÉ DEVSECOPS (SCA RISK ENGINE)")
    print("=" * line_width)
    print(header)
    print("-" * line_width)
    for row in rows:
        print(row)
    print("=" * line_width)

    counts = {code: 0 for code in PRIORITY_ORDER}
    for r in results:
        counts[r.priority_code] += 1
    print("Synthèse : " + "  ".join(f"{c}={n}" for c, n in counts.items())
          + f"  (total {len(results)})")
    return results


# ---------------------------------------------------------------------------
# Parsing des rapports Trivy (Étape 5)
# ---------------------------------------------------------------------------

def _best_cvss(cvss: dict | None) -> float | None:
    """Choisit le score CVSS d'un bloc Trivy `CVSS` : NVD d'abord, puis les autres sources."""
    if not cvss:
        return None
    sources = ["nvd", *sorted(k for k in cvss if k != "nvd")]
    for source in sources:
        data = cvss.get(source) or {}
        for key in ("V40Score", "V3Score"):
            if data.get(key):
                return float(data[key])
    return None


EXPLOIT_REFERENCE_PATTERNS = ("exploit-db.com", "packetstormsecurity", "/exploits/")


def resolve_exploitability(cve_id: str, references: list[str], kev: set[str],
                           unreachable: set[str]) -> str:
    """Détermine le statut CTI d'une CVE.

    Trivy ne fournit ni l'information CISA KEV ni l'atteignabilité : elles viennent
    du catalogue KEV fourni et de la liste de CVE déclarées non atteignables.
    La détection de PoC public est une heuristique sur les références Trivy.
    """
    if cve_id in unreachable:
        return "UNREACHABLE"
    if cve_id in kev:
        return "CISA_KEV_EXPLOITED"
    if any(p in ref.lower() for ref in references for p in EXPLOIT_REFERENCE_PATTERNS):
        return "PUBLIC_POC"
    return "NO_KNOWN_EXPLOIT"


def parse_trivy_json(report: dict, asset_name: str, asset_context: str,
                     kev: set[str], unreachable: set[str]) -> list[VulnerabilityAlert]:
    """Format natif : Results[].Vulnerabilities[]."""
    alerts = []
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            alerts.append(VulnerabilityAlert(
                cve_id=v["VulnerabilityID"],
                package=v.get("PkgName", "?"),
                installed_version=v.get("InstalledVersion", "?"),
                asset_name=asset_name,
                asset_context=asset_context,
                severity=v.get("Severity", "UNKNOWN"),
                cvss_score=_best_cvss(v.get("CVSS")),
                exploitability=resolve_exploitability(
                    v["VulnerabilityID"], v.get("References") or [], kev, unreachable),
            ))
    return alerts


_SARIF_FIELD = re.compile(r"^(Package|Installed Version|Severity):\s*(.+)$", re.MULTILINE)


def parse_trivy_sarif(report: dict, asset_name: str, asset_context: str,
                      kev: set[str], unreachable: set[str]) -> list[VulnerabilityAlert]:
    """Format SARIF : runs[].results[] + runs[].tool.driver.rules[].

    Le paquet et la version ne sont pas des champs structurés en SARIF :
    Trivy les place dans message.text, qu'il faut donc analyser.
    """
    alerts = []
    for run in report.get("runs") or []:
        rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules") or []}
        for res in run.get("results") or []:
            rule = rules.get(res.get("ruleId"), {})
            props = rule.get("properties") or {}
            tags = [t.upper() for t in props.get("tags") or []]
            if "VULNERABILITY" not in tags:
                continue  # ignore les résultats secrets / misconfig

            fields = dict(_SARIF_FIELD.findall(res.get("message", {}).get("text", "")))
            severity = fields.get("Severity") or next(
                (t for t in tags if t in SEVERITY_WEIGHTS), "UNKNOWN")
            # security-severity est rempli à partir du CVSS quand il existe ; sinon
            # Trivy y met une valeur dérivée de la sévérité, cohérente avec la matrice.
            raw_score = props.get("security-severity")
            cvss = float(raw_score) if raw_score not in (None, "") else None
            references = [rule.get("helpUri", "")]

            cve_id = res["ruleId"]
            alerts.append(VulnerabilityAlert(
                cve_id=cve_id,
                package=fields.get("Package", "?"),
                installed_version=fields.get("Installed Version", "?"),
                asset_name=asset_name,
                asset_context=asset_context,
                severity=severity,
                cvss_score=cvss,
                exploitability=resolve_exploitability(cve_id, references, kev, unreachable),
            ))
    return alerts


def load_trivy_report(path: Path, asset_name: str, asset_context: str,
                      kev: set[str], unreachable: set[str]) -> list[VulnerabilityAlert]:
    """Détecte le format (SARIF ou JSON natif) et dédoublonne les alertes."""
    report = json.loads(path.read_text(encoding="utf-8"))
    if "runs" in report:
        alerts = parse_trivy_sarif(report, asset_name, asset_context, kev, unreachable)
    elif "Results" in report or "SchemaVersion" in report:
        alerts = parse_trivy_json(report, asset_name, asset_context, kev, unreachable)
    else:
        raise ValueError(f"{path} : format non reconnu (ni SARIF, ni JSON natif Trivy)")

    unique = {}
    for a in alerts:
        unique.setdefault((a.cve_id, a.package, a.installed_version), a)
    return list(unique.values())


def load_kev_catalog(path: Path | None) -> set[str]:
    """Accepte le JSON officiel CISA KEV (vulnerabilities[].cveID) ou une liste texte."""
    if path is None:
        return set()
    text = path.read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {line.strip() for line in text.splitlines()
                if line.strip() and not line.startswith("#")}
    return {v["cveID"] for v in data.get("vulnerabilities", [])}


# ---------------------------------------------------------------------------
# Jeu de données de simulation (Étape 3.4)
# ---------------------------------------------------------------------------

SIMULATION_ALERTS = [
    # Urgence absolue : Log4Shell, CISA KEV, API publique de paiement -> 3x3x3 = 27 (P0)
    VulnerabilityAlert("CVE-2021-44228", "log4j-core", "2.14.1", "payment-gateway-api",
                       "INTERNET_FACING_CRITICAL", "CRITICAL", 10.0, "CISA_KEV_EXPLOITED"),
    # Spring4Shell sur un back-office interne sensible, PoC public -> 2x3x2 = 12 (P1)
    VulnerabilityAlert("CVE-2022-22965", "spring-beans", "5.3.17", "hr-backoffice",
                       "INTERNAL_SENSITIVE", "CRITICAL", 9.8, "PUBLIC_POC"),
    # Prototype pollution sur le portail client, sans exploit connu -> 3x2x1 = 6 (P2)
    VulnerabilityAlert("CVE-2020-8203", "lodash", "4.17.15", "customer-portal",
                       "INTERNET_FACING_CRITICAL", "HIGH", 7.4, "NO_KNOWN_EXPLOIT"),
    # Jinja2 (TP Trivy) sur l'API publique, sévérité moyenne avec PoC -> 3x1x2 = 6 (P2)
    VulnerabilityAlert("CVE-2024-22195", "jinja2", "3.0.0", "python-insecure-app",
                       "INTERNET_FACING_CRITICAL", "MEDIUM", 5.4, "PUBLIC_POC"),
    # urllib3 dans un batch interne isolé, PoC public -> 1x2x2 = 4 (P3)
    VulnerabilityAlert("CVE-2023-43804", "urllib3", "1.26.5", "hr-reporting-cron",
                       "INTERNAL_BATCH", "HIGH", 8.1, "PUBLIC_POC"),
    # Axios dans un batch interne, sans exploit -> 1x1x1 = 1 (P4)
    VulnerabilityAlert("CVE-2023-45857", "axios", "1.5.0", "hr-reporting-cron",
                       "INTERNAL_BATCH", "MEDIUM", 6.5, "NO_KNOWN_EXPLOIT"),
    # CVSS 9.8 mais méthode jamais appelée (Reachability négative) -> 3x3x0 = 0 (P4)
    VulnerabilityAlert("CVE-2023-35116", "jackson-databind", "2.14.0", "payment-gateway-api",
                       "INTERNET_FACING_CRITICAL", "CRITICAL", 9.8, "UNREACHABLE"),
]


# ---------------------------------------------------------------------------
# Point d'entrée
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input", type=Path,
                        help="Rapport Trivy (JSON natif ou SARIF). Absent = mode simulation.")
    parser.add_argument("--asset-name", default="python-insecure-app")
    parser.add_argument("--asset-context", default="INTERNET_FACING_CRITICAL",
                        choices=sorted(ASSET_CONTEXT_WEIGHTS))
    parser.add_argument("--kev-catalog", type=Path,
                        help="Catalogue CISA KEV local (JSON officiel ou une CVE par ligne).")
    parser.add_argument("--unreachable", nargs="*", default=[], metavar="CVE",
                        help="CVE dont la Reachability Analysis est négative.")
    parser.add_argument("--fail-on", choices=PRIORITY_ORDER,
                        help="Code retour 1 si une alerte atteint cette priorité ou plus grave.")
    args = parser.parse_args(argv)

    try:
        if args.input:
            alerts = load_trivy_report(args.input, args.asset_name, args.asset_context,
                                       load_kev_catalog(args.kev_catalog),
                                       set(args.unreachable))
        else:
            alerts = SIMULATION_ALERTS
        results = run_triage_engine(alerts)
    except (OSError, ValueError, KeyError) as exc:
        print(f"Erreur : {exc}", file=sys.stderr)
        return 2

    if args.fail_on:
        limit = PRIORITY_ORDER.index(args.fail_on)
        blocking = [r for r in results if PRIORITY_ORDER.index(r.priority_code) <= limit]
        if blocking:
            print(f"❌ Quality Gate : {len(blocking)} alerte(s) {args.fail_on} ou plus grave.")
            return 1
        print(f"✅ Quality Gate : aucune alerte {args.fail_on} ou plus grave.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
