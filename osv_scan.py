import json
import sys
import urllib.request

req_path = sys.argv[1]
pkgs = []
with open(req_path, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        name, ver = line.split("==", 1)
        pkgs.append((name.strip(), ver.strip()))

queries = [
    {"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in pkgs
]
body = json.dumps({"queries": queries}).encode()
req = urllib.request.Request(
    "https://api.osv.dev/v1/querybatch",
    data=body,
    headers={"Content-Type": "application/json"},
)
res = json.load(urllib.request.urlopen(req, timeout=60))

hits = {}
for (n, v), result in zip(pkgs, res["results"]):
    vulns = result.get("vulns") or []
    if vulns:
        hits[f"{n}=={v}"] = [vu["id"] for vu in vulns]

detail_cache = {}
report = {}
for pkg, ids in hits.items():
    entries = []
    for vid in ids:
        if vid not in detail_cache:
            try:
                detail_cache[vid] = json.load(
                    urllib.request.urlopen(
                        f"https://api.osv.dev/v1/vulns/{vid}", timeout=60
                    )
                )
            except Exception as e:
                detail_cache[vid] = {"id": vid, "error": str(e)}
        d = detail_cache[vid]
        fixed = []
        pkg_name = pkg.split("==")[0].lower()
        for aff in d.get("affected", []):
            if aff.get("package", {}).get("name", "").lower() != pkg_name:
                continue
            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    if "fixed" in ev:
                        fixed.append(ev["fixed"])
        sev = [s.get("score") for s in d.get("severity", [])]
        entries.append(
            {
                "id": d.get("id", vid),
                "aliases": d.get("aliases", []),
                "summary": d.get("summary") or (d.get("details") or "")[:200],
                "severity": sev,
                "fixed_versions": sorted(set(fixed)),
            }
        )
    report[pkg] = entries

print(json.dumps(report, indent=2))
print(f"\n# scanned {len(pkgs)} packages, {len(hits)} with known vulns", file=sys.stderr)
