# CX Engine

> Evolved from the original CX-Engine prototype. The simulated AD/web stubs live in `legacy/`.

A fast, precision-first malware engine that unifies open-source signature feeds, YARA rules and APK
heuristics behind one Python core, one CLI, one HTTP API and a TypeScript SDK.

Built for app stores and mobile apps: it answers "is this APK known bad, known good, or just odd?"
without flagging every app that asks for a permission.

## Why it flags less

| Verdict | How it is reached |
|---|---|
| `malicious` | Exact hash in a signature feed, or a YARA rule tagged `confidence = "high"` |
| `suspicious` | Heuristic score over the threshold (default 50). Never reaches `malicious` on its own |
| `trusted` | Exact file or signing key published by F-Droid / IzzyOnDroid |
| `clean` | Everything else |

- Single capabilities score zero. Only malware-typical combinations score (SMS stealer, overlay banker, dropper).
- Store-like behaviour (`REQUEST_INSTALL_PACKAGES`, `QUERY_ALL_PACKAGES`) is never penalised alone.
- SMS clients are recognised and discounted. ClamAV PUA signatures are excluded on purpose.
- An exact allowlist match overrides a signature hit, since that conflict is almost always a list error.

## Architecture

```mermaid
flowchart LR
  APK --> I[inspect: hashes, manifest, signers, dex needles]
  I --> H[hash lookup: SQLite]
  I --> A[allowlist: file + signer]
  I --> Y[YARA, optional]
  I --> R[heuristics]
  I --> D[your detectors]
  H & A & Y & R & D --> V[verdict]
```

A scan reads the APK once. Hash lookups are primary-key reads on raw bytes (microseconds).
Typical scan time is dominated by hashing the file and scanning dex for a handful of byte needles.

## Signature sources

| Source | Type | Notes |
|---|---|---|
| MalwareBazaar (abuse.ch) | bad hashes | Set `CX_ABUSECH_KEY` if abuse.ch requires an Auth-Key for exports. `--full` for the full dump |
| ClamAV | bad hashes | `.hdb` / `.hsb` from `main.cvd` and `daily.cvd`. Android-only by default (`--scope all` for everything). Conditional downloads via ETag |
| F-Droid | known good | Exact file hashes and signer fingerprints |
| IzzyOnDroid | known good | Same, wider coverage |
| Your own | either | `cx import list.txt --source mine [--good]` |

Feed URLs belong to third parties and can change. They live in one dict in `src/cx_engine/feeds.py`.
Check each feed's licence and terms before redistributing data. The engine downloads at runtime and
does not ship any feed content.

YARA is optional: `pip install "cx-engine[yara]"` and drop `.yar` files into `~/.cx-engine/rules`
(for example from Neo23x0/signature-base or Yara-Rules). Tag a rule `confidence = "high"` to make it confirming.

## Quick start

```bash
pip install -e ".[server]"
cx update                       # download feeds
cx scan app.apk another/folder  # exit code 2 malicious, 1 suspicious, 0 otherwise
cx lookup <sha256>
cx stats
cx export --out blocklist.txt   # sha256 list for on-device use
cx serve --port 8787            # HTTP API
```

Docker: `docker build -t cx-engine . && docker run -p 8787:8787 -v cxdata:/data -e CX_API_KEY=secret cx-engine`

Run `cx update` on a schedule (cron, or `POST /v1/update`).

## HTTP API

Set `CX_API_KEY` to require an `X-API-Key` header.

| Method | Path | Purpose |
|---|---|---|
| GET | `/healthz` | status and signature counts |
| GET | `/v1/hash/{md5\|sha1\|sha256}` | reputation by hash, no upload |
| POST | `/v1/hashes/check` | batch, up to 1000 hashes |
| POST | `/v1/scan` | multipart upload, full scan |
| POST | `/v1/update` | refresh feeds in the background |

## Connect it to cx-store

```bash
cd sdk && npm install && npm run build
```

```ts
import { CxEngineClient, toReputation } from "@cx/engine-sdk";
const cx = new CxEngineClient({ baseUrl: "https://engine.example.com", apiKey: "..." });

// in shieldScan(), beside the VirusTotal lookup:
jobs.push(cx.lookupHash(sha).then((r) => { reps.push(toReputation(r)); }).catch(() => {}));
```

Only the SHA-256 leaves the phone, matching your current privacy model. `toReputation` returns the same
`Reputation` shape cx-store already uses, so `combine()` needs no changes beyond adding `"cx-engine"` to the
source union. `@cx/engine-sdk/native` exports a `ShieldBadge` component built on lucide icons.
See `examples/cx-store-shield-integration.ts`.

## Use from Python

```python
from cx_engine import Engine, Finding

eng = Engine()

@eng.register_detector
def no_debuggable_release(facts):
    if facts.package and facts.package.endswith(".debug"):
        yield Finding("ORG-001", "Debug build", "detector", "low", 10)

print(eng.scan_path("app.apk").to_dict())
```

## Tuning

`CX_SUSPICIOUS_THRESHOLD` (default 50) controls how many heuristic points make an app `suspicious`.
`CX_ENGINE_HOME` moves the data directory.

## Scope

CX Engine identifies known malware and a few high-signal behaviour combinations in Android packages.
It is not a replacement for a full sandbox or behavioural analysis, and no static engine catches
everything. Treat `clean` as "nothing found", not as a guarantee.

## Development

```bash
pip install -e ".[server,dev]"
ruff check src tests && pytest -q
```

Licence: MIT.
