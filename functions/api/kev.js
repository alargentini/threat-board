// GET /api/kev — normalised CISA Known Exploited Vulnerabilities catalog.
// Edge-cached for 6h; upstream is hit roughly once per Cloudflare region.
//
//   /api/kev                  → the full catalog (all items, ~1 MB)
//   /api/kev?mode=brief       → first page (24 items) + summary stats, for the first paint
//   /api/kev?cve=CVE-2024-1234 → one full item (used by the drawer before the catalog lands)

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const CACHE_KEY = 'https://threat-board.internal/kev/v1';
const TTL = 21600; // 6 hours

const json = (body, status = 200, extra = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      ...extra
    }
  });

function normalise(raw) {
  const items = (raw.vulnerabilities || []).map((v) => ({
    cve: v.cveID,
    vendor: v.vendorProject || 'Unknown',
    product: v.product || '',
    name: v.vulnerabilityName || v.cveID,
    added: v.dateAdded,
    due: v.dueDate || '',
    ransom: String(v.knownRansomwareCampaignUse || '').toLowerCase() === 'known',
    action: v.requiredAction || '',
    desc: v.shortDescription || '',
    cwes: Array.isArray(v.cwes) ? v.cwes : []
  }));
  items.sort((a, b) => (a.added < b.added ? 1 : a.added > b.added ? -1 : 0));
  return {
    catalogVersion: raw.catalogVersion || null,
    dateReleased: raw.dateReleased || null,
    count: items.length,
    fetchedAt: new Date().toISOString(),
    source: 'CISA KEV',
    items
  };
}

const daysBetween = (a, b) =>
  Math.round((Date.parse(b + 'T00:00:00Z') - Date.parse(a + 'T00:00:00Z')) / 86400000);

function summarise(items) {
  const todayISO = new Date().toISOString().slice(0, 10);
  const now = new Date();
  const monthly = [];
  for (let i = 23; i >= 0; i--) {
    const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1));
    monthly.push({
      key: `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`,
      label: `${String(d.getUTCMonth() + 1).padStart(2, '0')}/${String(d.getUTCFullYear()).slice(2)}`,
      count: 0
    });
  }
  const monthIndex = new Map(monthly.map((m) => [m.key, m]));
  const vendorCounts = new Map();
  const cweCounts = new Map();
  let last30 = 0;
  let last7 = 0;
  let ransom = 0;

  for (const v of items) {
    const age = daysBetween(v.added, todayISO);
    if (age <= 30) last30++;
    if (age <= 7) last7++;
    if (v.ransom) ransom++;
    const m = monthIndex.get(String(v.added).slice(0, 7));
    if (m) m.count++;
    vendorCounts.set(v.vendor, (vendorCounts.get(v.vendor) || 0) + 1);
    (v.cwes || []).forEach((c) => cweCounts.set(c, (cweCounts.get(c) || 0) + 1));
  }

  const top = (map, n) => [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);

  return {
    total: items.length,
    last30,
    last7,
    ransom,
    vendors: vendorCounts.size,
    monthly24: monthly,
    topVendors: top(vendorCounts, 8),
    cweTop: top(cweCounts, 8)
  };
}

async function loadCatalog(context) {
  const cache = caches.default;
  const hit = await cache.match(CACHE_KEY);
  if (hit) {
    const body = await hit.json();
    return { body, cache: 'hit' };
  }
  const upstream = await fetch(KEV_URL, {
    headers: { 'user-agent': 'ThreatBoard/1.0 (+https://threat-board.pages.dev)' },
    cf: { cacheTtl: TTL, cacheEverything: true }
  });
  if (!upstream.ok) throw new Error('CISA KEV feed unavailable (' + upstream.status + ')');
  const body = normalise(await upstream.json());
  const stored = json(body, 200, { 'cache-control': `public, max-age=1800, s-maxage=${TTL}` });
  context.waitUntil(cache.put(CACHE_KEY, stored.clone()));
  return { body, cache: 'miss' };
}

export async function onRequestGet(context) {
  const url = new URL(context.request.url);
  const mode = url.searchParams.get('mode') || '';
  const cve = (url.searchParams.get('cve') || '').trim().toUpperCase();

  try {
    const { body, cache } = await loadCatalog(context);
    const headers = {
      'cache-control': `public, max-age=1800, s-maxage=${TTL}`,
      'x-threat-board-cache': cache
    };

    if (cve) {
      const item = body.items.find((v) => v.cve.toUpperCase() === cve);
      return item
        ? json({ cve: item.cve, item }, 200, headers)
        : json({ error: 'not_in_catalog', cve }, 404, headers);
    }

    if (mode === 'brief') {
      const limit = Math.min(120, Math.max(1, parseInt(url.searchParams.get('limit') || '24', 10) || 24));
      return json(
        {
          catalogVersion: body.catalogVersion,
          dateReleased: body.dateReleased,
          count: body.count,
          fetchedAt: body.fetchedAt,
          source: body.source,
          stats: summarise(body.items),
          items: body.items.slice(0, limit)
        },
        200,
        headers
      );
    }

    return json(body, 200, headers);
  } catch (err) {
    return json(
      { error: 'fetch_failed', message: String(err && err.message ? err.message : err) },
      502
    );
  }
}
