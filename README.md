# Threat Board — لوحة التهديدات

A live board of every vulnerability in CISA's Known Exploited Vulnerabilities catalog, enriched with FIRST EPSS exploit-likelihood scores and NIST NVD CVSS detail. Bilingual Arabic/English, mobile-first, no paid API keys, no mock data.

لوحة حيّة لكل ثغرة مُستغَلّة فعليًا في العالم، من كتالوج CISA KEV، مُثراة بدرجات EPSS لاحتمال الاستغلال وتفاصيل CVSS من NVD. عربي وإنجليزي، موبايل أولًا، بلا مفاتيح مدفوعة وبلا بيانات وهمية.

- **Live:** https://threat-board.pages.dev
- **Author:** Mohamed Hisham Fathy — [alargentini.pages.dev](https://alargentini.pages.dev) · [GitHub](https://github.com/alargentini)

---

## Why this exists

Most "threat dashboards" are either a static mock-up or a paid feed behind a key. This one answers a narrower, more useful question: **which vulnerabilities are confirmed to be exploited in the wild right now, and how exposed am I to each one?** It takes the three free sources that together answer that — CISA KEV (confirmed exploitation), FIRST EPSS (probability of exploitation in the next 30 days), NIST NVD (severity and technical detail) — and puts them behind one interface with a single edge-cached pipeline.

## Features

| | |
|---|---|
| **Live catalog** | 1,800+ KEV entries, refreshed from CISA's feed every 6 hours |
| **Risk enrichment** | EPSS score + percentile per CVE, CVSS v3.1/v4.0 score, severity and vector from NVD |
| **Compliance view** | Days remaining (or overdue) against CISA's required remediation date |
| **Search & filter** | Free-text across name/vendor/product/description, ransomware filter, year, vendor, "overdue only", five sort orders |
| **CVE inspector** | Type any `CVE-YYYY-NNNN` to open a detail panel — works for CVEs outside the catalog too (NVD + EPSS) |
| **Analytics** | Monthly addition trend (24 months), top vendors, ransomware share, top CWE classes — hand-built SVG, no chart library |
| **Bilingual** | Full Arabic (RTL) and English (LTR) with a single toggle |
| **Mobile-first** | Designed at 390px; no horizontal overflow, cards collapse from a six-column grid |
| **Shareable deep links** | `#/cve/CVE-2024-3400` opens straight to the detail panel |

## Architecture

```
Browser (vanilla ES modules, no build step)
   │
   ├── GET /api/kev        ──►  Cloudflare Pages Function ──►  cisa.gov KEV feed
   ├── GET /api/epss?cve=  ──►  Cloudflare Pages Function ──►  api.first.org EPSS
   └── GET /api/cve?id=    ──►  Cloudflare Pages Function ──►  services.nvd.nist.gov
                                     │
                                     └── Cache API (edge) + cf.cacheTtl
                                         KEV 6h · EPSS 6h · NVD 24h
```

**Why a proxy at all?** The CISA feed does not send `Access-Control-Allow-Origin`, so the browser cannot read it directly. The Pages Function fetches it server-side, strips the fields the UI does not need (notes, forensic triage), normalises the shape and caches the result at the edge — so CISA sees roughly one request per Cloudflare region per six hours instead of one per visitor.

**Why NVD on demand?** The un-keyed NVD 2.0 API allows 5 requests per 30 seconds. Fetching CVSS for 1,800 CVEs at page load would be rate-limited into failure, so detail is fetched when a CVE is opened and cached for a day. Rate-limit responses are surfaced to the user instead of being retried in a loop.

## Data sources

| Source | What it contributes | Endpoint | Update cadence | Auth |
|---|---|---|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Confirmed in-the-wild exploitation, required action, remediation due date, ransomware flag, CWEs | `known_exploited_vulnerabilities.json` | Weekdays | None |
| [FIRST EPSS](https://www.first.org/epss/) | Probability of exploitation in the next 30 days + percentile | `api.first.org/data/v1/epss` | Daily | None |
| [NIST NVD 2.0](https://nvd.nist.gov/developers/vulnerabilities) | CVSS base score/severity/vector, description, references | `services.nvd.nist.gov/rest/json/cves/2.0` | Continuous | None (rate-limited) |

## API

| Endpoint | Returns |
|---|---|
| `GET /api/kev` | `{ catalogVersion, dateReleased, count, fetchedAt, items[] }` — normalised KEV catalog |
| `GET /api/epss?cve=CVE-A,CVE-B` | `{ count, scores: { "CVE-…": { epss, percentile, date } } }` (max 100 per call) |
| `GET /api/cve?id=CVE-…` | `{ id, published, description, cvss:{version,score,severity,vector}, weaknesses[], references[], cisa{} }` |

All three validate input, set `Cache-Control`, and return structured errors (`upstream_failed`, `nvd_rate_limited`, `invalid_cve`) rather than throwing.

## Run locally

```bash
npm install -g wrangler        # or use npx
git clone https://github.com/alargentini/threat-board.git
cd threat-board
wrangler pages dev public      # serves the site + /api functions on http://localhost:8788
```

Static-only preview (no live data):

```bash
cd public && python3 -m http.server 8000
```

## Deploy

```bash
export CLOUDFLARE_API_TOKEN=…   # token scoped to Cloudflare Pages:Edit
export CLOUDFLARE_ACCOUNT_ID=…
wrangler pages deploy public --project-name threat-board
```

No build step, no environment variables, no secrets in the repo.

## Design decisions

- **No framework.** The whole UI is ~1,000 lines of vanilla JS and CSS. The payload is small, there is nothing to hydrate, and the first render is the data — which matters on the 3G connections a lot of this audience is actually on.
- **Charts by hand.** Four SVG charts generated in ~150 lines instead of shipping 90 KB of charting library. Each mark carries a native `<title>` tooltip and the container has an `aria-label`.
- **Edge caching as a feature.** The proxy exists for CORS, but the cache TTLs are what make the board fast and keep the upstreams happy. Cache hits are labelled with `x-threat-board-cache`.
- **Degrade, never block.** EPSS failures leave the board fully usable (the badge just does not appear); NVD rate limits show an inline message; a KEV failure shows a retry state instead of an empty table.
- **Arabic first.** The default language is Arabic with RTL layout, and technical identifiers (CVE IDs, CWE classes, EPSS) stay in Latin script and monospace — how Egyptian security practitioners actually read them.

## Limitations

- KEV only covers vulnerabilities with confirmed exploitation; absence from the catalog is not proof of safety.
- EPSS is a probability model, not a verdict, and it is a snapshot from the previous day.
- NVD without an API key is rate-limited; heavy first-time browsing of detail panels may show a "busy" state.
- No asset inventory or scanning: this board tells you what is dangerous, not whether you run it.

## Roadmap

- [ ] Saved watchlists (local storage first)
- [ ] EPSS trend sparkline per CVE (30-day history)
- [ ] CISA advisories as a second feed
- [ ] ICS/OT filter (CISA KEV includes OT entries)
- [ ] RSS/JSON export of a filtered view

## License

MIT — see [LICENSE](LICENSE). Data belongs to CISA, FIRST and NIST under their own terms.
