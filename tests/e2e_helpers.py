from apisec.application import services as svc


def lab_project(db, lab, slug="lab"):
    with db.session_scope() as s:
        p = svc.create_project(s, "Lab", slug)
        p.allow_private_cidrs = ["127.0.0.1/32"]
        svc.add_scope_rule(s, p, "include", "cidr", "127.0.0.1/32", [lab.port])
        svc.add_scope_rule(s, p, "exclude", "url_prefix", f"{lab.url}/api/v1/admin")
        svc.add_target(s, p, "lab", lab.url)
        svc.acknowledge_authorization(s, p, "tester", "Local minilab owned by the test suite; loopback only.")
        return p.id
