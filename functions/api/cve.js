// GET /api/cve?id=CVE-YYYY-NNNN
// Normalised NVD 2.0 detail (CVSS, description, references). Cached 24h at the edge so the
// un-keyed NVD rate limit (5 requests / 30s) is not a problem for visitors.

const CVE_RE = /^CVE-\d{4}-\d{4,}$/i;
const TTL = 86400;

const json = (body, status = 200, extra = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'cache-control': `public, max-age=3600, s-maxage=${TTL}`,
      ...extra
    }
  });

function pickCvss(metrics = {}) {
  const order = ['cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2'];
  for (const key of order) {
    const list = metrics[key];
    if (!Array.isArray(list) || !list.length) continue;
    const primary = list.find((m) => m.type === 'Primary') || list[0];
    const data = primary.cvssData || {};
    const score = Number(data.baseScore);
    if (!Number.isFinite(score)) continue;
    return {
      version: data.version ? `CVSS ${data.version}` : key,
      score,
      severity: data.baseSeverity || primary.baseSeverity || null,
      vector: data.vectorString || null
    };
  }
  return null;
}

export async function onRequestGet(context) {
  const url = new URL(context.request.url);
  const id = (url.searchParams.get('id') || '').trim().toUpperCase();
  if (!CVE_RE.test(id)) return json({ error: 'invalid_cve' }, 400);

  const cacheKey = new Request(`https://threat-board.internal/nvd/v1?id=${id}`);
  const cache = caches.default;
  const hit = await cache.match(cacheKey);
  if (hit) return hit;

  try {
    const upstream = await fetch(
      `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(id)}`,
      { headers: { accept: 'application/json', 'user-agent': 'ThreatBoard/1.0' }, cf: { cacheTtl: TTL, cacheEverything: true } }
    );

    if (upstream.status === 403 || upstream.status === 429) {
      return json({ error: 'nvd_rate_limited', message: 'NVD rate limit reached; retry shortly.' }, 429);
    }
    if (upstream.status === 404) return json({ error: 'not_found', id }, 404);
    if (!upstream.ok) return json({ error: 'upstream_failed', status: upstream.status }, 502);

    const payload = await upstream.json();
    const vuln = (payload.vulnerabilities || [])[0];
    if (!vuln) return json({ error: 'not_found', id }, 404);

    const cve = vuln.cve || {};
    const description = (cve.descriptions || []).find((d) => d.lang === 'en')?.value || '';
    const body = {
      id: cve.id || id,
      published: cve.published || null,
      lastModified: cve.lastModified || null,
      status: cve.vulnStatus || null,
      description,
      cvss: pickCvss(cve.metrics),
      weaknesses: [...new Set((cve.weaknesses || []).flatMap((w) => (w.description || []).map((d) => d.value)))].slice(0, 8),
      references: [...new Set((cve.references || []).map((r) => r.url).filter(Boolean))].slice(0, 6),
      cisa: cve.cisaExploitAdd
        ? { exploitAdd: cve.cisaExploitAdd, actionDue: cve.cisaActionDue || null, requiredAction: cve.cisaRequiredAction || null }
        : null
    };
    const res = json(body);
    context.waitUntil(cache.put(cacheKey, res.clone()));
    return res;
  } catch (err) {
    return json({ error: 'fetch_failed', message: String(err && err.message ? err.message : err) }, 502);
  }
}
