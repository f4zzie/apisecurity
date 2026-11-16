"""Report renderers: JSON, CSV, HTML, SARIF, PDF. All consume `builder.build_report` output."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from apisec.domain.errors import ValidationFailed
from apisec.testing.status import SECURITY_TESTING_STATEMENT

FORMATS = {
    "json": ("application/json", "json"),
    "csv": ("text/csv; charset=utf-8", "csv"),
    "html": ("text/html; charset=utf-8", "html"),
    "sarif": ("application/sarif+json", "sarif"),
    "pdf": ("application/pdf", "pdf"),
}
_env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                   autoescape=select_autoescape(default=True, default_for_string=True))  # fmt: skip
_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def render(fmt: str, doc: dict[str, Any]) -> bytes:
    if fmt == "json":
        return json.dumps(doc, indent=2, ensure_ascii=False).encode()
    if fmt == "csv":
        return render_csv(doc)
    if fmt == "html":
        return _env.get_template("report.html.j2").render(r=doc, statement=SECURITY_TESTING_STATEMENT).encode()
    if fmt == "sarif":
        return json.dumps(render_sarif(doc), indent=2, ensure_ascii=False).encode()
    if fmt == "pdf":
        return render_pdf(doc)
    raise ValidationFailed(f"unknown report format {fmt!r}; choose one of {sorted(FORMATS)}")


def _cell(value: Any) -> str:
    """CSV cells from targets are untrusted: neutralise spreadsheet formula injection."""
    text = "; ".join(str(v) for v in value) if isinstance(value, list) else "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA) else text


def render_csv(doc: dict[str, Any]) -> bytes:
    """Endpoint inventory, one row per endpoint. Preamble rows start with '#'."""
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow([f"# {SECURITY_TESTING_STATEMENT}"])
    w.writerow(
        [f"# APIsec endpoint inventory - project {doc['project']['slug']} - scan {doc['scan']['id']} - generated {doc['generated_at']}"]
    )
    cols = ["method", "canonical_url", "host", "path_template", "api_type", "classification", "source_classification",
            "validation_state", "validated", "confidence", "sources", "auth_requirements", "parameters",
            "observed_in_this_scan", "deprecated", "first_seen", "last_seen"]  # fmt: skip
    w.writerow(cols)
    for e in doc["endpoints"]:
        row = dict(e)
        row["parameters"] = [f"{p['in']}:{p['name']}" for p in e["parameters"]]
        w.writerow([_cell(row.get(c)) for c in cols])
    return out.getvalue().encode("utf-8")


def render_sarif(doc: dict[str, Any]) -> dict[str, Any]:
    """SARIF 2.1.0. `results` is empty by construction: SARIF results are findings, and APIsec ran
    no security tests. The inventory and limitations travel in the run's properties and
    notifications so that a consumer sees *why* there are no results."""
    notes = [{"level": "warning", "descriptor": {"id": "APISEC-SECURITY-TESTING-NOT-RUN"},
              "message": {"text": doc["security_testing"]["detail"]}}]  # fmt: skip
    notes += [{"level": "note", "descriptor": {"id": "APISEC-LIMITATION"}, "message": {"text": str(text)}}
              for text in doc["limitations"] if not str(text).startswith("Security testing:")]  # fmt: skip
    for a in doc["adapters"]:
        if a["status"] in ("failed", "timeout", "unavailable"):
            notes.append({"level": "note" if a["status"] == "unavailable" else "warning",
                          "descriptor": {"id": f"APISEC-ADAPTER-{a['status'].upper()}"},
                          "message": {"text": f"{a['adapter']}: {a['status']} {a['error']}".strip()}})  # fmt: skip
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "APIsec", "version": doc["generator"]["version"],
                                "informationUri": "https://apisec.local/", "rules": [],
                                "properties": {"mode": "reconnaissance", "securityTesting": "not_implemented"}}},
            "automationDetails": {"id": f"apisec/{doc['project']['slug']}/{doc['scan']['id']}"},
            "invocations": [{
                "executionSuccessful": doc["scan"]["status"] == "completed",
                "startTimeUtc": doc["scan"]["started_at"], "endTimeUtc": doc["scan"]["finished_at"],
                "toolExecutionNotifications": notes,
            }],
            "results": [],
            "properties": {
                "securityTesting": doc["security_testing"],
                "summary": doc["summary"], "coverage": doc["coverage"],
                "configHash": doc["reproducibility"]["config_hash"],
                "endpointInventory": [{"method": e["method"], "url": e["canonical_url"], "classification": e["classification"],
                                       "validationState": e["validation_state"], "sources": e["sources"]} for e in doc["endpoints"]],
            },
        }],
    }  # fmt: skip


def render_pdf(doc: dict[str, Any]) -> bytes:
    from fpdf import FPDF

    def t(value: Any, limit: int = 110) -> str:
        text = str(value if value is not None else "-")
        text = text if len(text) <= limit else text[: limit - 3] + "..."
        return text.encode("latin-1", "replace").decode("latin-1")  # core fonts are latin-1

    pdf = FPDF(orientation="L", format="A4")
    pdf.set_auto_page_break(True, margin=12)
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 9, t(f"APIsec reconnaissance report - {doc['project']['name']}"), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_fill_color(255, 236, 179)
    pdf.cell(0, 8, t(SECURITY_TESTING_STATEMENT), new_x="LMARGIN", new_y="NEXT", fill=True)
    pdf.set_font("Helvetica", "", 9)
    pdf.multi_cell(0, 4.5, t(doc["security_testing"]["detail"], 400), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)
    s, sc, cov = doc["summary"], doc["scan"], doc["coverage"] or {}
    lines = [
        f"Scan {sc['id']}  profile={sc['profile']}  status={sc['status']}",
        f"Started {sc['started_at']}  finished {sc['finished_at']}  config sha256:{doc['reproducibility']['config_hash']}",
        f"Targets: {', '.join(doc['scope']['targets']) or '-'}",
        f"Scope include: {', '.join(r['pattern'] for r in doc['scope']['include']) or '-'}   exclude: {', '.join(r['pattern'] for r in doc['scope']['exclude']) or '-'}",
        f"Endpoints discovered: {s['endpoints_discovered']}   validated: {s['endpoints_validated']}   unvalidated: {s['endpoints_unvalidated']}   assets: {s['assets']}",
        f"Requests used: {(cov.get('request_budget') or {}).get('used', '-')} of {(cov.get('request_budget') or {}).get('limit', '-')}",
        "Confirmed security findings: not applicable (no security tests were run)",
    ]  # fmt: skip
    for line in lines:
        pdf.cell(0, 5, t(line, 180), new_x="LMARGIN", new_y="NEXT")

    def table(title: str, widths: list[int], header: list[str], rows: list[list[Any]]) -> None:
        pdf.ln(3)
        pdf.set_font("Helvetica", "B", 11)
        pdf.cell(0, 7, t(title), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "B", 8)
        for w, h in zip(widths, header, strict=True):
            pdf.cell(w, 5, t(h), border="B")
        pdf.ln()
        pdf.set_font("Helvetica", "", 7.5)
        for row in rows:
            for w, v in zip(widths, row, strict=True):
                pdf.cell(w, 4.5, t(v, int(w / 1.45)))
            pdf.ln()
        if not rows:
            pdf.cell(0, 4.5, "none", new_x="LMARGIN", new_y="NEXT")

    table("Adapters", [45, 35, 28, 20, 150], ["Adapter", "Stage", "Status", "Events", "Detail"],
          [[a["adapter"], a["stage"], a["status"], a["events"], a["error"]] for a in doc["adapters"]])  # fmt: skip
    table("Endpoint inventory", [16, 120, 38, 36, 18, 50], ["Method", "URL", "Classification", "Validation", "Conf.", "Sources"],
          [[e["method"], e["canonical_url"], e["classification"], e["validation_state"], e["confidence"], ", ".join(e["sources"])]
           for e in doc["endpoints"][:2000]])  # fmt: skip
    pdf.ln(3)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 7, "Limitations", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 8)
    for item in doc["limitations"] or ["none recorded"]:
        pdf.multi_cell(0, 4.2, t("- " + str(item), 600), new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())
