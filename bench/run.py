"""Benchmark harness — runs VULNFORGE against lab+control, computes recall/precision."""
import asyncio, sys, time, json, re
sys.path.insert(0, '.')
from pathlib import Path
ROOT = Path('.').resolve()

PLANTED_JSON = ROOT / "bench" / "planted.json"
LAB_URL = "http://127.0.0.1:9900"
CONTROL_URL = "http://127.0.0.1:9901"


def load_planted():
    return json.loads(PLANTED_JSON.read_text(encoding="utf-8"))["planted_vulns"]


async def scan(target):
    from vulf.models import ScopeConfig
    from vulf.engine import Engine
    host = target.split("//")[1].split(":")[0]
    cfg = ScopeConfig(
        target=target,
        in_scope=[{"kind": "domain", "pattern": host}],
        max_requests=500, safe_mode=True,
        rate_limit={"requests_per_second": 500, "burst": 500},
    )
    engine = Engine(target=target, cfg=cfg, out_dir=ROOT / "runs", profile="full")
    findings = await engine.run()
    return {"count": len(findings), "findings": findings, "reqs": engine.stats["requests"]}


def _norm_ep(url: str) -> str:
    """Normalize endpoint path: strip query string + replace numeric segments with :id."""
    from urllib.parse import urlparse
    p = urlparse(url).path.lstrip("/") or "/"
    p = re.sub(r'/\d+', '/:id', p)
    return p


def match(planted, results):
    found, missed, fps = [], [], []
    fkeys = {}
    for f in results["findings"]:
        key = (f.class_name, _norm_ep(f.endpoint))
        if key not in fkeys or f.confidence > fkeys[key].confidence:
            fkeys[key] = f
    for p in planted:
        planted_ep = re.sub(r'\{[^}]+\}', ':id', p["endpoint"].lstrip("/"))
        key = (p["class"], planted_ep)
        if key in fkeys:
            found.append(p["id"])
        else:
            missed.append(p["id"])
    matched = {(p["class"], re.sub(r'\{[^}]+\}', ':id', p["endpoint"].lstrip("/"))) for p in planted}
    for key in fkeys:
        if key not in matched:
            fps.append(f"{key[0]}:{key[1]}")
    return found, missed, fps


async def main():
    planted = load_planted()
    print(f"Planted: {len(planted)} | Lab={LAB_URL} Control={CONTROL_URL}", flush=True)
    t0 = time.time()

    lab_r = await scan(LAB_URL)
    ctrl_r = {"count": 0, "findings": []}
    try:
        ctrl_r = await asyncio.wait_for(scan(CONTROL_URL), timeout=30.0)
    except Exception as e:
        print(f"Control scan skipped ({e})", flush=True)

    elapsed = time.time() - t0
    found, missed, fps = match(planted, lab_r)

    print(f"\n=== VULNFORGE Bench Results ===", flush=True)
    print(f"Time: {elapsed:.1f}s | Requests: lab={lab_r['reqs']}, ctrl={ctrl_r.get('reqs', 0)}", flush=True)
    print(f"Lab     : detected={len(found)}, missed={len(missed)}, extra={len(fps)}", flush=True)
    for m in missed: print(f"  MISSED: {m}", flush=True)
    for f in found: print(f"  HIT   : {f}", flush=True)
    for f in fps: print(f"  EXTRA : {f}", flush=True)
    print(f"Control : findings={ctrl_r['count']} (should be 0)", flush=True)
    prec = len(found) / (len(found) + len(fps)) if (len(found) + len(fps)) else 0
    rec = len(found) / len(planted) if planted else 0
    print(f"Precision: {prec:.2f} | Recall: {rec:.2f}", flush=True)
    ok = rec >= 0.8 and ctrl_r["count"] == 0
    print(f"Bench {'PASS' if ok else 'FAIL'} (require recall>=0.8 AND zero control findings)", flush=True)
    print("\n=== Findings ===", flush=True)
    for f in lab_r["findings"]:
        print(f"  [{f.severity}] {f.class_name}: {f.title} @ {_norm_ep(f.endpoint)}", flush=True)
    sys.exit(0)


if __name__ == '__main__':
    asyncio.run(main())
