"""Fetch SBOM (package inventory) for all ASPM::Application assets."""
import os
import json
from dotenv import load_dotenv
from falconpy import OAuth2, CloudSecurityAssets

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
auth = OAuth2(
    client_id=os.environ["FALCON_CLIENT_ID"],
    client_secret=os.environ["FALCON_CLIENT_SECRET"],
    base_url=os.environ.get("FALCON_BASE_URL", "https://api.crowdstrike.com"),
)
csa = CloudSecurityAssets(auth_object=auth)


def fetch_apps():
    """Return all ASPM::Application assets."""
    apps = []
    after = None
    while True:
        kwargs = {"filter": "resource_type:'ASPM::Application'", "limit": 100}
        if after:
            kwargs["after"] = after
        r = csa.query_assets(**kwargs)
        if r["status_code"] != 200:
            print(f"query_assets error: {r['status_code']} {r['body'].get('errors')}")
            break
        ids = r["body"].get("resources") or []
        if not ids:
            break
        r2 = csa.get_assets(ids=ids)
        apps.extend(r2["body"].get("resources") or [])
        after = r["body"].get("meta", {}).get("pagination", {}).get("after")
        if not after:
            break
    return apps


def fetch_packages(gcrn):
    """Paginate combined_application_findings for type=packages."""
    packages = []
    offset = 0
    limit = 1000
    while True:
        r = csa.combined_application_findings(
            gcrn=gcrn, type="packages", limit=limit, offset=offset
        )
        if r["status_code"] != 200:
            print(f"  findings error: {r['status_code']} {r['body'].get('errors')}")
            break
        resources = r["body"].get("resources") or []
        findings = (resources[0].get("findings") or []) if resources else []
        packages.extend(findings)
        total = r["body"].get("meta", {}).get("pagination", {}).get("total", 0)
        offset += limit
        if offset >= total:
            break
    return packages


def main():
    print("Fetching ASPM applications...")
    apps = fetch_apps()
    print(f"Found {len(apps)} application(s)\n")

    sboms = []
    for app in apps:
        gcrn = app.get("id", "")
        name = app.get("resource_name") or app.get("resource_id", "unknown")
        provider = app.get("cloud_provider", "")
        account = app.get("account_id", "")
        region = app.get("region", "")

        if not gcrn:
            print(f"  [{name}] skipped — no gcrn")
            continue

        packages = fetch_packages(gcrn)
        detected  = [p for p in packages if p.get("usage_level") == "Detected"]
        imported  = [p for p in packages if p.get("usage_level") == "Imported"]

        print(f"  {name}")
        print(f"    Provider: {provider or 'N/A'}  Account: {account or 'N/A'}  Region: {region or 'N/A'}")
        print(f"    Packages: {len(packages)} total  ({len(detected)} detected, {len(imported)} imported)")
        if packages:
            versioned = [p for p in packages if p.get("version")]
            print(f"    With version: {len(versioned)}")
            for p in sorted(versioned, key=lambda x: x["name"])[:5]:
                print(f"      {p['name']} {p['version']}  [{p.get('usage_level','')}]")
            if len(versioned) > 5:
                print(f"      ... and {len(versioned) - 5} more")
        print()

        sboms.append({
            "app_name":    name,
            "gcrn":        gcrn,
            "provider":    provider,
            "account_id":  account,
            "region":      region,
            "package_count": len(packages),
            "packages":    sorted(packages, key=lambda x: x["name"]),
        })

    # Write to JSON
    out_file = "app_sboms.json"
    with open(out_file, "w") as f:
        json.dump(sboms, f, indent=2)
    print(f"Wrote {len(sboms)} SBOM(s) to {out_file}")


if __name__ == "__main__":
    main()
