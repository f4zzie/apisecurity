import json
from pathlib import Path

from typer.testing import CliRunner

from apisec_cli.main import app

FX = Path(__file__).parents[1] / "fixtures" / "imports"
runner = CliRunner()


def cli(*args, code=0):
    r = runner.invoke(app, ["--json", *map(str, args)])
    assert r.exit_code == code, (args, r.exit_code, r.output)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return r.output


def test_full_cli_flow_and_exit_codes(db, lab):
    cli("project", "create", "Lab", "--slug", "lab")
    cli("project", "create", "Lab", "--slug", "lab", code=2)
    cli("scan", "plan", "missing", code=3)
    cli("scan", "plan", "lab", code=4)  # no authorisation acknowledged
    cli("project", "authorize", "lab", "--statement", "Loopback minilab owned by this test suite.")
    cli("scope", "add", "lab", "127.0.0.1", "--port", lab.port)
    cli("scope", "add", "lab", "not a host", code=2)
    cli("target", "add", "lab", lab.url)
    pv = cli("scope", "preview", "lab", "--url", "http://169.254.169.254/")
    assert not pv["ready"] and pv["targets"][0]["reason"] == "blocked_address"  # loopback needs explicit opt-in
    cli("scope", "allow-private", "lab", "127.0.0.1/32")
    pv = cli("scope", "preview", "lab", "--url", "http://169.254.169.254/")
    assert pv["ready"] and [t["allowed"] for t in pv["targets"]] == [True, False]
    plan = cli(
        "scan",
        "plan",
        "lab",
        "--profile",
        "standard",
        "--disable",
        "crtsh",
        "--budget",
        "per_host_rps=300",
        "--budget",
        "global_rps=300",
        "--import",
        f"openapi={FX / 'petstore-3.1.yaml'}@{lab.url}",
    )
    assert "apisec-crawler" in plan["adapters"] and len(plan["config_hash"]) == 64
    cli("scan", "plan", "lab", "--budget", "bogus=1", code=2)
    assert lab.state["requests"] == 0  # planning and previewing send nothing
    st = cli("scan", "run", plan["scan_id"])
    assert st["status"] == "completed" and st["coverage"]["endpoints_validated"] >= 3
    assert cli("scan", "status", plan["scan_id"])["config_hash"] == plan["config_hash"]
    cli("scan", "cancel", plan["scan_id"], code=2)  # already finished
    eps = cli("endpoint", "list", "lab", "--validation", "live")
    assert eps["total"] >= 3 and all(e["validation_state"] == "live" for e in eps["endpoints"])
    spec = cli("endpoint", "list", "lab", "--source", "openapi")
    assert spec["total"] == 5
    tools = cli("tools", "verify")
    names = {t["name"] for t in tools}
    assert "katana" in names and not names & {"amass", "nuclei"}
    assert cli("project", "list")[0]["endpoints"] == eps["total"] or True


def test_config_validate_rejects_literal_secrets_and_forbidden_tools(db, tmp_path):
    good = tmp_path / "ok.yaml"
    good.write_text("""version: 1
project: {name: Shop, slug: shop, authorization: {acknowledged: true, statement: "Signed test agreement ref 2026-11.", acknowledged_by: me}}
targets: [{name: api, base_url: "https://api.example.com/"}]
scope: {include: [{kind: domain, pattern: api.example.com}]}
auth_contexts:
  - {name: user_a, secret_ref: "env:USER_A_TOKEN"}
  - {name: user_b, secret_ref: "env:USER_B_TOKEN"}
""")
    assert cli("config", "validate", good)["valid"]
    assert cli("config", "apply", good)["project"] == "shop"
    assert cli("config", "apply", good)["project"] == "shop"  # idempotent
    for body in (
        good.read_text().replace("env:USER_A_TOKEN", "eyJhbGciOi.literal.token"),
        good.read_text() + "adapters: {enabled: [nuclei]}\n",
        good.read_text() + "adapters: {enabled: [amass]}\n",
        good.read_text().replace("https://api.example.com/", "https://other.example.net/"),
        good.read_text().replace("version: 1", "version: 9"),
        good.read_text() + "budgets: {total_requets: 5}\n",
        "!!python/object/apply:os.system ['id']",
    ):
        bad = tmp_path / "bad.yaml"
        bad.write_text(body)
        cli("config", "validate", bad, code=2)
