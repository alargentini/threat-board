// GET /api/kev — normalised CISA Known Exploited Vulnerabilities catalog.
// Edge-cached for 6h; upstream is hit roughly once per Cloudflare region.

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

export async function onRequestGet(context) {
  const cache = caches.default;
  const hit = await cache.match(CACHE_KEY);
  if (hit) {
    const res = new Response(hit.body, hit);
    res.headers.set('x-threat-board-cache', 'hit');
    return res;
  }

  try {
    const upstream = await fetch(KEV_URL, {
      headers: { 'user-agent': 'ThreatBoard/1.0 (+https://threat-board.pages.dev)' },
      cf: { cacheTtl: TTL, cacheEverything: true }
    });
    if (!upstream.ok) {
      return json({ error: 'upstream_failed', status: upstream.status, message: 'CISA KEV feed unavailable' }, 502);
    }
    const raw = await upstream.json();
    const body = normalise(raw);
    const res = json(body, 200, {
      'cache-control': `public, max-age=1800, s-maxage=${TTL}`,
      'x-threat-board-cache': 'miss'
    });
    context.waitUntil(cache.put(CACHE_KEY, res.clone()));
    return res;
  } catch (err) {
    return json({ error: 'fetch_failed', message: String(err && err.message ? err.message : err) }, 502);
  }
}
