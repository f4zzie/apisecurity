import asyncio

import httpx

from tests.conftest import free_port


def test_gateway_forwards_to_upstream_and_reports_bad_gateway(lab):
    from apisec_api.gateway import serve

    async def go():
        port, dead = free_port(), free_port()
        ok = asyncio.ensure_future(serve(f"127.0.0.1:{port}", f"127.0.0.1:{lab.port}"))
        bad_port = free_port()
        bad = asyncio.ensure_future(serve(f"127.0.0.1:{bad_port}", f"127.0.0.1:{dead}"))
        await asyncio.sleep(0.2)
        async with httpx.AsyncClient(trust_env=False) as c:
            r = await c.get(f"http://127.0.0.1:{port}/api/v1/health")
            b = await c.get(f"http://127.0.0.1:{bad_port}/")
        ok.cancel()
        bad.cancel()
        return r.json(), b.status_code

    body, bad_status = asyncio.run(go())
    assert body == {"status": "ok"} and bad_status == 502
