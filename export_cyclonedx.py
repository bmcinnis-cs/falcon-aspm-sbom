"""Export ASPM application SBOMs to CycloneDX 1.5 JSON format.

Reads from app_sboms.json if present, otherwise re-fetches from the API.
Writes one .cdx.json file per application into ./cyclonedx/.
"""
import os
import json
import uuid
import re
from datetime import datetime, timezone
from dotenv import load_dotenv

OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "cyclonedx")
SBOMS_CACHE = os.path.join(os.path.dirname(__file__), "app_sboms.json")


# ── purl helpers ──────────────────────────────────────────────────────────────

# Patterns to guess ecosystem from package name / context.
# CrowdStrike ASPM currently surfaces Python packages; extend as needed.
_NPM_SCOPED = re.compile(r"^@[a-z]")
_MAVEN_COORDS = re.compile(r"^[a-z][a-z0-9_.-]+:[a-z][a-z0-9_.-]+$")

def _guess_ecosystem(name: str) -> str:
    if _NPM_SCOPED.match(name) or "/" in name:
        return "npm"
    if _MAVEN_COORDS.match(name):
        return "maven"
    return "pypi"  # default — ASPM surfaces Python packages today


def _purl(name: str, version: str) -> str:
    eco = _guess_ecosystem(name)
    encoded = name.replace("/", "%2F")
    if version:
        return f"pkg:{eco}/{encoded}@{version}"
    return f"pkg:{eco}/{encoded}"


def _safe_filename(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]", "_", name)


# ── CycloneDX builder ─────────────────────────────────────────────────────────

def build_cyclonedx(app: dict) -> dict:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    app_name = app["app_name"]
    packages = app.get("packages") or []

    components = []
    seen = set()
    for pkg in packages:
        name    = pkg.get("name", "")
        version = pkg.get("version", "")
        level   = pkg.get("usage_level", "")
        if not name:
            continue

        purl    = _purl(name, version)
        bom_ref = purl if purl not in seen else f"{purl}#{len(seen)}"
        seen.add(purl)

        component = {
            "type":    "library",
            "bom-ref": bom_ref,
            "name":    name,
        }
        if version:
            component["version"] = version
        component["purl"] = purl
        if level:
            component["properties"] = [
                {"name": "crowdstrike:aspm:usage_level", "value": level}
            ]
        components.append(component)

    bom = {
        "bomFormat":    "CycloneDX",
        "specVersion":  "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version":      1,
        "metadata": {
            "timestamp": now,
            "component": {
                "type":    "application",
                "bom-ref": f"app/{app_name}",
                "name":    app_name,
                "properties": [
                    {"name": "crowdstrike:aspm:gcrn",     "value": app.get("gcrn", "")},
                    {"name": "crowdstrike:aspm:provider",  "value": app.get("provider", "")},
                    {"name": "crowdstrike:aspm:account_id","value": app.get("account_id", "")},
                    {"name": "crowdstrike:aspm:region",    "value": app.get("region", "")},
                ],
            },
            "tools": [
                {
                    "vendor":  "CrowdStrike",
                    "name":    "Falcon ASPM",
                    "version": "1.0",
                }
            ],
        },
        "components": components,
    }
    return bom


# ── fetch fallback ─────────────────────────────────────────────────────────────

def fetch_sboms_from_api() -> list:
    load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
    from falconpy import OAuth2, CloudSecurityAssets
    auth = OAuth2(
        client_id=os.environ["FALCON_CLIENT_ID"],
        client_secret=os.environ["FALCON_CLIENT_SECRET"],
        base_url=os.environ.get("FALCON_BASE_URL", "https://api.crowdstrike.com"),
    )
    csa = CloudSecurityAssets(auth_object=auth)

    # Query all ASPM apps
    apps_raw = []
    after = None
    while True:
        kwargs = {"filter": "resource_type:'ASPM::Application'", "limit": 100}
        if after:
            kwargs["after"] = after
        r = csa.query_assets(**kwargs)
        if r["status_code"] != 200:
            break
        ids = r["body"].get("resources") or []
        if not ids:
            break
        r2 = csa.get_assets(ids=ids)
        apps_raw.extend(r2["body"].get("resources") or [])
        after = r["body"].get("meta", {}).get("pagination", {}).get("after")
        if not after:
            break

    sboms = []
    for app in apps_raw:
        gcrn = app.get("id", "")
        name = app.get("resource_name") or app.get("resource_id", "unknown")
        if not gcrn:
            continue

        packages = []
        offset, limit = 0, 1000
        while True:
            r3 = csa.combined_application_findings(gcrn=gcrn, type="packages", limit=limit, offset=offset)
            if r3["status_code"] != 200:
                break
            resources = r3["body"].get("resources") or []
            findings  = (resources[0].get("findings") or []) if resources else []
            packages.extend(findings)
            total = r3["body"].get("meta", {}).get("pagination", {}).get("total", 0)
            offset += limit
            if offset >= total:
                break

        sboms.append({
            "app_name":    name,
            "gcrn":        gcrn,
            "provider":    app.get("cloud_provider", ""),
            "account_id":  app.get("account_id", ""),
            "region":      app.get("region", ""),
            "package_count": len(packages),
            "packages":    sorted(packages, key=lambda x: x["name"]),
        })

    return sboms


# ── main ──────────────────────────────────────────────────────────────────────

def main():
    if os.path.exists(SBOMS_CACHE):
        print(f"Reading from {SBOMS_CACHE}")
        with open(SBOMS_CACHE) as f:
            sboms = json.load(f)
    else:
        print("app_sboms.json not found — fetching from API...")
        sboms = fetch_sboms_from_api()

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    print(f"Exporting {len(sboms)} SBOM(s) to {OUTPUT_DIR}/\n")
    for app in sboms:
        name = app["app_name"]
        pkg_count = app.get("package_count") or len(app.get("packages") or [])

        bom  = build_cyclonedx(app)
        filename = f"{_safe_filename(name)}.cdx.json"
        path = os.path.join(OUTPUT_DIR, filename)
        with open(path, "w") as f:
            json.dump(bom, f, indent=2)

        comp_count = len(bom["components"])
        print(f"  {name:<45} {pkg_count:>4} packages  →  {filename}")

    print(f"\nDone. {len(sboms)} file(s) written to {OUTPUT_DIR}/")


if __name__ == "__main__":
    main()
