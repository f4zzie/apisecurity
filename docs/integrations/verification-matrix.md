# Integration verification matrix

Generated 2026-11-16T09:51:21+00:00 on Linux x86_64 by `scripts/verify_integrations.py`. Do not edit by hand.

| Status | Meaning |
| --- | --- |
| verified | the real program ran against a controlled target, exited 0, and APIsec parsed events that match what the target really contains |
| partial | events were parsed and correct, but the run did not finish within the verification limit; **not verified** |
| wrong_output | events were parsed but do not match the target; **not verified** |
| executed_no_events | the program ran but produced nothing APIsec could parse here; **not verified** |
| failed / timeout | the program exited non-zero, or produced nothing before the limit; **not verified** |
| not_installed | the program is not present; flags and parser are **unverified** |
| deferred | code exists but is not registered, so no scan can run it |

Network isolation for external tools on this host: **available**.

| Adapter | Kind | Stage | Scope enforcement | Egress | Pinned | Detected | Status | Events | Detail |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| apisec-crawler | native | active_discovery | broker | - | - | builtin | **verified** | 8 |  |
| apisec-js | native | js_analysis | not_applicable | - | - | builtin | **verified** | 10 |  |
| arjun | external | active_discovery | proxy_env | proxy-only | 2.2.7 | 2.2.7 | **verified** | 2 |  |
| crtsh | native | passive_discovery | not_applicable | - | - | builtin | **verified** | 2 |  (re-verified 2026-11-16T09:53:15+00:00) |
| dns | native | passive_discovery | not_applicable | - | - | builtin | **verified** | 1 |  |
| feroxbuster | external | active_discovery | proxy | proxy-only | 2.13.1 | 2.13.1 | **verified** | 6 |  |
| ffuf | external | active_discovery | proxy | proxy-only | v2.3.0 | 2.3.0 | **verified** | 5 |  |
| gau | external | passive_discovery | not_applicable | host | v2.2.4 | 2.2.4 | **verified** | 1294 |  |
| go-crawler | native | active_discovery | broker | - | - | 0.1.0 | **verified** | 7 | go-crawler: blocked not_in_scope http://out-of-scope.invalid/x |
| go-probe | native | active_discovery | broker | - | - | 0.1.0 | **verified** | 1 |  |
| gospider | external | active_discovery | proxy | proxy-only | v1.1.6 | 1.1.6 | **verified** | 20 | gospider: unparseable output line skipped |
| grpcurl | external | active_discovery | preflight | host | v1.9.4 | 1.9.4 | **verified** | 3 |  |
| hakrawler | external | active_discovery | proxy | proxy-only | v0.0.0-2026080 | 0.0.0-20260805 | **verified** | 7 |  |
| httpx | external | active_discovery | proxy | proxy-only | v1.12.0 | 1.12.0 | **verified** | 2 |  |
| jsluice | external | js_analysis | not_applicable | none | v0.0.0-2024011 | 0.0.0-20240110 | **verified** | 10 |  |
| katana | external | active_discovery | proxy | proxy-only | v1.8.0 | 1.8.0 | **verified** | 8 |  |
| kiterunner | external | active_discovery | preflight | host | v1.0.2 | 1.0.2 | **verified** | 4 |  |
| linkfinder | external | js_analysis | not_applicable | none | 1debac5dace472 | 1debac5dace472 | **verified** | 7 |  |
| masscan | external | infrastructure | preflight | - | 1.3.2 | - | **not_installed** | 0 | masscan not found on PATH |
| naabu | external | infrastructure | preflight | host | v2.7.0 | 2.7.0 | **verified** | 1 |  |
| nmap | external | infrastructure | preflight | host | 7.9 | 7.992 | **verified** | 1 |  |
| paramspider | external | passive_discovery | not_applicable | host | c44bdaae54789b | c44bdaae54789b | **verified** | 374 |  |
| playwright | native | browser_discovery | proxy | - | 1.65.2 | 1.65.2 | **verified** | 6 |  |
| secretfinder | external | js_analysis | not_applicable | none | d06119dedd9c15 | d06119dedd9c15 | **verified** | 1 |  |
| subfinder | external | passive_discovery | not_applicable | host | v2.17.0 | 2.17.0 | **verified** | 489 |  |
| waybackurls | external | passive_discovery | not_applicable | host | v0.1.0 | 0.1.0 | **executed_no_events** | 0 |  |
| xnlinkfinder | external | js_analysis | not_applicable | none | 8.2 | 8.2 | **verified** | 6 |  |
| zap | external | - | - | - | - | - | **deferred** | 0 | not registered; security testing and findings are deferred |
| schemathesis | external | - | - | - | - | - | **deferred** | 0 | not registered; security testing and findings are deferred |
| restler | external | - | - | - | - | - | **deferred** | 0 | not registered; security testing and findings are deferred |
| gitleaks | external | - | - | - | - | - | **deferred** | 0 | not registered; security testing and findings are deferred |
| semgrep | external | - | - | - | - | - | **deferred** | 0 | not registered; security testing and findings are deferred |
| trufflehog | external | - | - | - | - | - | **deferred** | 0 | not registered; security testing and findings are deferred |

Totals: executed_no_events: 1, not_installed: 1, verified: 25, deferred: 6
