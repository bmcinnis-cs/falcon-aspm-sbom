# Falcon ASPM SBOM Export

> Fetch Software Bill of Materials (SBOM) for every application tracked by [CrowdStrike Falcon ASPM](https://www.crowdstrike.com/platform/application-security/) and export to [CycloneDX 1.5 JSON](https://cyclonedx.org/) format using the [FalconPy SDK](https://github.com/CrowdStrike/falconpy).

---

## What It Produces

Two scripts that work together:

| Script | Output |
|---|---|
| `fetch_app_sboms.py` | Fetches package inventory for all `ASPM::Application` assets and writes `app_sboms.json` |
| `export_cyclonedx.py` | Reads `app_sboms.json` and writes one `.cdx.json` file per application into `cyclonedx/` |

Each CycloneDX file contains:

- **`metadata.component`** — the application (name, GCRN, provider, account ID, region)
- **`components`** — one entry per package with `name`, `version` (when available), `purl`, and a `crowdstrike:aspm:usage_level` property

### Usage level

| Value | Meaning |
|---|---|
| `Detected` | Package found in the container filesystem or image layer |
| `Imported` | Package actively imported in application source code |

### Package URL (purl)

Ecosystem is inferred from the package name. ASPM currently surfaces Python packages — `pkg:pypi/` is the default. npm (scoped packages) and Maven (`group:artifact`) are also handled automatically.

---

## Prerequisites

- Python 3.8+
- CrowdStrike Falcon API credentials with the following scope:

| Scope | Permission |
|---|---|
| Cloud Security Assets | Read |

> **Cloud Security Assets — Read** is required to query `ASPM::Application` resources and call the `combined/application-findings` endpoint that returns package inventory.

> Applications must be onboarded to Falcon ASPM before they appear. If `fetch_app_sboms.py` reports 0 applications, verify that at least one application is visible under **Application Security → Application Explorer** in the Falcon console.

---

## Quick Start

**1. Clone and enter the repo**

```bash
git clone https://github.com/bmcinnis-cs/falcon-aspm-sbom.git
cd falcon-aspm-sbom
```

**2. Create and activate a virtual environment**

```bash
python -m venv .venv
```

| Platform | Activation command |
|---|---|
| macOS / Linux | `source .venv/bin/activate` |
| Windows (cmd) | `.venv\Scripts\activate.bat` |
| Windows (PowerShell) | `.venv\Scripts\Activate.ps1` |

**3. Install dependencies**

```bash
pip install crowdstrike-falconpy python-dotenv
```

**4. Configure credentials**

```bash
cp .env.example .env
```

Edit `.env` with your Falcon API credentials:

```ini
FALCON_CLIENT_ID=your_client_id_here
FALCON_CLIENT_SECRET=your_client_secret_here
```

For tenants outside the US-1 region, also set:

```ini
FALCON_BASE_URL=https://api.us-2.crowdstrike.com
```

| Region | Base URL |
|---|---|
| US-1 (default) | `https://api.crowdstrike.com` |
| US-2 | `https://api.us-2.crowdstrike.com` |
| EU-1 | `https://api.eu-1.crowdstrike.com` |
| US-GOV-1 | `https://api.laggar.gcw.crowdstrike.com` |

**5. Fetch SBOMs**

```bash
python fetch_app_sboms.py
```

Output:
- Prints a summary table to stdout (package count, detected vs. imported breakdown, top versioned packages per app)
- Writes `app_sboms.json` — full package inventory for all applications

**6. Export to CycloneDX**

```bash
python export_cyclonedx.py
```

Output:
- Writes one `<app-name>.cdx.json` file per application to `cyclonedx/`

To re-fetch fresh data from the API before exporting, delete `app_sboms.json` and re-run step 5, or run both scripts together:

```bash
python fetch_app_sboms.py && python export_cyclonedx.py
```

---

## Output Structure

```
cyclonedx/
  product-service.cdx.json
  payment-service.cdx.json
  mcp-server.cdx.json
  ...
app_sboms.json
```

### Example component

```json
{
  "type": "library",
  "bom-ref": "pkg:pypi/boto3@1.24.0",
  "name": "boto3",
  "version": "1.24.0",
  "purl": "pkg:pypi/boto3@1.24.0",
  "properties": [
    {
      "name": "crowdstrike:aspm:usage_level",
      "value": "Imported"
    }
  ]
}
```

---

## API Endpoints Used

| Endpoint | Purpose |
|---|---|
| `GET /cloud-security-assets/queries/assets/v1` | List all ASPM::Application asset IDs |
| `GET /cloud-security-assets/entities/assets/v1` | Fetch full asset records (name, GCRN, provider, account, region) |
| `GET /cloud-security-assets/combined/application-findings/v1` | Fetch package inventory per application (`type=packages`) |
