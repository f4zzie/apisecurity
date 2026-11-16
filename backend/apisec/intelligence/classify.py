"""CWE -> OWASP API Security Top 10 (2023) mapping and light keyword classification."""

from __future__ import annotations

import re

CWE_TO_OWASP: dict[str, str] = {
    "CWE-639": "API1:2023", "CWE-284": "API1:2023", "CWE-285": "API1:2023", "CWE-566": "API1:2023",
    "CWE-287": "API2:2023", "CWE-306": "API2:2023", "CWE-307": "API2:2023", "CWE-798": "API2:2023", "CWE-347": "API2:2023",
    "CWE-384": "API2:2023", "CWE-521": "API2:2023", "CWE-613": "API2:2023", "CWE-294": "API2:2023",
    "CWE-915": "API3:2023", "CWE-213": "API3:2023", "CWE-200": "API3:2023", "CWE-201": "API3:2023",
    "CWE-400": "API4:2023", "CWE-770": "API4:2023", "CWE-799": "API4:2023", "CWE-1333": "API4:2023", "CWE-409": "API4:2023",
    "CWE-862": "API5:2023", "CWE-863": "API5:2023", "CWE-269": "API5:2023",
    "CWE-841": "API6:2023", "CWE-840": "API6:2023",
    "CWE-918": "API7:2023",
    "CWE-16": "API8:2023", "CWE-942": "API8:2023", "CWE-209": "API8:2023", "CWE-319": "API8:2023", "CWE-1004": "API8:2023",
    "CWE-614": "API8:2023", "CWE-611": "API8:2023", "CWE-89": "API8:2023", "CWE-78": "API8:2023", "CWE-94": "API8:2023",
    "CWE-1059": "API9:2023", "CWE-1053": "API9:2023",
    "CWE-20": "API10:2023", "CWE-502": "API10:2023", "CWE-829": "API10:2023",
}  # fmt: skip

_KEYWORDS: list[tuple[str, str]] = [
    (r"\b(idor|bola|insecure direct object|object[- ]level authori[sz]ation)\b", "API1:2023"),
    (r"\b(authentication bypass|jwt|session fixation|credential stuffing|brute[- ]force)\b", "API2:2023"),
    (r"\b(mass assignment|excessive data exposure|property[- ]level)\b", "API3:2023"),
    (r"\b(denial of service|rate limit|resource exhaustion|redos)\b", "API4:2023"),
    (r"\b(privilege escalation|function[- ]level authori[sz]ation|bfla)\b", "API5:2023"),
    (r"\b(ssrf|server[- ]side request forgery)\b", "API7:2023"),
    (r"\b(misconfiguration|cors|verbose error|stack trace)\b", "API8:2023"),
    (r"\b(graphql|grpc|rest api|openapi|swagger|api endpoint)\b", ""),  # API-relevant, no category
]
_CWE = re.compile(r"CWE-\d{1,5}", re.I)
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
_GHSA = re.compile(r"\bGHSA(?:-[0-9a-z]{4}){3}\b", re.I)


def owasp_categories(cwes: list[str], text: str = "") -> list[str]:
    found = {CWE_TO_OWASP[c.upper()] for c in cwes if c.upper() in CWE_TO_OWASP}
    low = text.lower()
    for pattern, cat in _KEYWORDS:
        if cat and re.search(pattern, low):
            found.add(cat)
    return sorted(found, key=lambda c: int(c[3:].split(":")[0]))


def api_relevant(cwes: list[str], text: str) -> bool:
    low = text.lower()
    return bool(owasp_categories(cwes, text)) or any(re.search(p, low) for p, _ in _KEYWORDS)


def extract_ids(text: str) -> dict[str, list[str]]:
    return {
        "cve": sorted({m.upper() for m in _CVE.findall(text)}),
        "ghsa": sorted({m[:4].upper() + m[4:].lower() for m in _GHSA.findall(text)}),
        "cwe": sorted({m.upper() for m in _CWE.findall(text)}, key=lambda c: int(c[4:])),
    }
