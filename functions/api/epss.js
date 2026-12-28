// GET /api/epss?cve=CVE-1,CVE-2,... (max 100)
// Proxies FIRST EPSS so the browser makes one call per batch, and caches the batch at the edge.

const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
const TTL = 21600; // 6 hours — EPSS scores update daily

const json = (body, status = 200, extra = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'cache-control': `public, max-age=1800, s-maxage=${TTL}`,
      ...extra
    }
  });

export async function onRequestGet(context) {
  const url = new URL(context.request.url);
  const raw = (url.searchParams.get('cve') || '').trim();
  if (!raw) return json({ error: 'missing_cve', scores: {} }, 400);

  const cves = [...new Set(raw.split(',').map((c) => c.trim().toUpperCase()).filter(Boolean))];
  const invalid = cves.filter((c) => !CVE_RE.test(c));
  if (invalid.length) return json({ error: 'invalid_cve', invalid: invalid.slice(0, 5), scores: {} }, 400);
  if (cves.length > 100) return json({ error: 'too_many', limit: 100, scores: {} }, 400);

  const key = [...cves].sort().join(',');
  const cacheKey = new Request(`https://threat-board.internal/epss/v1?cve=${encodeURIComponent(key)}`);
  const cache = caches.default;
  const hit = await cache.match(cacheKey);
  if (hit) return hit;

  try {
    const upstream = await fetch(`https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cves.join(','))}`, {
      headers: { accept: 'application/json', 'user-agent': 'ThreatBoard/1.0' },
      cf: { cacheTtl: TTL, cacheEverything: true }
    });
    if (!upstream.ok) return json({ error: 'upstream_failed', status: upstream.status, scores: {} }, 502);

    const payload = await upstream.json();
    const scores = {};
    for (const row of payload.data || []) {
      const epss = Number(row.epss);
      const percentile = Number(row.percentile);
      if (!Number.isFinite(epss)) continue;
      scores[row.cve] = {
        epss,
        percentile: Number.isFinite(percentile) ? percentile : 0,
        date: row.date || null
      };
    }
    const res = json({ count: Object.keys(scores).length, scores });
    context.waitUntil(cache.put(cacheKey, res.clone()));
    return res;
  } catch (err) {
    return json({ error: 'fetch_failed', message: String(err && err.message ? err.message : err), scores: {} }, 502);
  }
}
