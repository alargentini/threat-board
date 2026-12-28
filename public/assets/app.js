/* Threat Board — client app
   Live data: CISA KEV (via edge function), FIRST EPSS, NIST NVD 2.0
   No frameworks, no build step. */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const state = {
  lang: 'ar',
  catalog: null,
  items: [],
  view: [],
  page: 1,
  perPage: 24,
  epss: new Map(),
  filters: { q: '', ransom: '', year: '', vendor: '', sort: 'added-desc', newOnly: false },
  openCve: null,
  loading: false
};

const I18N = {
  ar: {
    skip: 'تخطَّ إلى اللوحة',
    brandSub: 'لوحة التهديدات · CISA KEV',
    live: 'بيانات حيّة',
    stale: 'بيانات مخزّنة',
    eyebrow: 'استخبارات تهديدات مفتوحة المصدر',
    heroTitle: 'كل ثغرة مُستغَلّة فعليًا في العالم، في لوحة واحدة.',
    heroLede: 'بيانات مباشرة من كتالوج CISA للثغرات المعروفة الاستغلال، مُثراة بدرجات EPSS لاحتمال الاستغلال وتفاصيل CVSS من NVD. ابحث، فلتر، وافهم المخاطر في ثوانٍ.',
    lookupLabel: 'ابحث عن ثغرة',
    lookupPlaceholder: 'CVE-2026-12345 أو Cisco / Fortinet / Ivanti…',
    lookupBtn: 'افحص الثغرة',
    chartTimeline: 'إضافات الكتالوج شهريًا',
    chartTimelineSub: 'آخر 24 شهرًا',
    chartVendors: 'أكثر البائعين تأثرًا',
    chartVendorsSub: 'أعلى 8 بائعين بعدد الثغرات',
    chartRansom: 'برامج الفدية',
    chartRansomSub: 'نسبة الثغرات المرتبطة بحملات فدية',
    chartCwe: 'أنواع الضعف الأكثر شيوعًا',
    chartCweSub: 'تصنيفات CWE',
    searchPlaceholder: 'ابحث في الاسم، البائع، المنتج، الوصف…',
    filterRansomAll: 'كل الثغرات',
    filterRansomYes: 'مرتبطة بفدية فقط',
    filterRansomNo: 'بدون فدية',
    sortAddedDesc: 'الأحدث إضافة',
    sortAddedAsc: 'الأقدم إضافة',
    sortDueAsc: 'أقرب موعد استحقاق',
    sortEpssDesc: 'أعلى احتمال استغلال',
    sortVendor: 'اسم البائع',
    filterNew: 'الجديدة فقط (30 يوم)',
    reset: 'مسح',
    resultSuffix: 'نتيجة من كتالوج CISA KEV',
    thCve: 'CVE',
    thName: 'الثغرة',
    thVendor: 'البائع / المنتج',
    thAdded: 'أُضيفت',
    thDue: 'الاستحقاق',
    thRisk: 'المخاطر',
    emptyTitle: 'مفيش نتائج مطابقة.',
    loadMore: 'تحميل المزيد',
    methodTitle: 'إزاي اللوحة شغالة',
    methodSub: 'خط معالجة بسيط، بدون مفاتيح مدفوعة، وبدون بيانات وهمية.',
    m1t: '١ · المصادر',
    m1d: 'كتالوج CISA KEV للثغرات المُستغَلّة فعليًا، ودرجات EPSS من FIRST لاحتمال الاستغلال، وتفاصيل CVSS من NIST NVD. كلها واجهات عامة مجانية.',
    m2t: '٢ · خط المعالجة',
    m2d: 'دوال Cloudflare Pages بتجيب المصدر وتُطبّعه وتخزّنه على الحافة لمدة ٦ ساعات، فالطلب بيخرج مرة واحدة لكل منطقة تقريبًا بدل مرة لكل زائر.',
    m3t: '٣ · الحدود',
    m3d: 'اللوحة مش ماسح ضوئي؛ بتعرض اللي اتأكد إنه مُستغَل فعليًا. NVD بدون مفتاح محدود المعدل، فالتفاصيل بتُجلب عند الطلب ومُخزّنة يوم كامل.',
    footerRole: 'تصميم وبناء: أمن سيبراني، بيانات، وسحابة',
    footerNote: 'مصادر البيانات عامة ومجانية. اللوحة أداة استكشاف تعليمية وليست بديلًا عن إدارة التصحيحات في مؤسستك.',
    kpiTotal: 'إجمالي الثغرات في الكتالوج',
    kpiTotalSub: 'منذ 2021 حتى الآن',
    kpiNew30: 'أُضيفت آخر 30 يوم',
    kpiNew30Sub: 'وتيرة الإضافات الحالية',
    kpiRansom: 'مرتبطة ببرامج فدية',
    kpiRansomSub: 'استغلال مؤكد في حملات فدية',
    kpiNew7: 'أُضيفت آخر 7 أيام',
    kpiNew7Sub: 'سرعة الإضافات هذا الأسبوع',
    newBadge: 'جديد',
    kpiVendors: 'بائعين مختلفين',
    kpiVendorsSub: 'عبر منتجات وشركات متعددة',
    updatedLabel: 'كتالوج',
    showing: 'عرض',
    of: 'من',
    overdueBy: 'متأخرة بـ',
    dueIn: 'باقي',
    dueToday: 'تستحق اليوم',
    day: 'يوم',
    days: 'يوم',
    ransomKnown: 'فدية معروفة',
    notInKev: 'الثغرة دي مش موجودة في كتالوج CISA KEV.',
    notInKevBody: 'مفيش دليل عام إنها مُستغَلّة فعليًا. البيانات تحت من NVD و EPSS لو متاحة.',
    secOverview: 'الوصف',
    secAction: 'الإجراء المطلوب',
    secRisk: 'تقييم المخاطر',
    secLinks: 'روابط المصادر',
    dueLabel: 'الموعد النهائي',
    addedLabel: 'أُضيفت للكتالوج',
    ransomLabel: 'حملات فدية',
    cweLabel: 'تصنيفات الضعف',
    epssLabel: 'EPSS · احتمال الاستغلال',
    epssSub: 'نسبة احتمالية الاستغلال خلال 30 يوم',
    cvssLabel: 'CVSS · شدة الثغرة',
    severity: 'التصنيف',
    score: 'الدرجة',
    published: 'تاريخ النشر',
    lastModified: 'آخر تحديث',
    references: 'مراجع',
    nvdLink: 'NVD',
    cisaLink: 'CISA KEV',
    loading: 'بيجيب البيانات…',
    epssNone: 'درجة EPSS غير متاحة لهذه الثغرة.',
    cvssNone: 'تفاصيل CVSS غير متاحة من NVD الآن.',
    nvdBusy: 'NVD مشغول أو تجاوزنا حد الطلبات — جرّب بعد شوية.',
    errorTitle: 'تعذّر تحميل كتالوج CISA.',
    errorRetry: 'إعادة المحاولة',
    riskCritical: 'حرجة',
    riskHigh: 'عالية',
    riskMedium: 'متوسطة',
    riskLow: 'منخفضة',
    searchHint: 'لو كتبت رقم CVE، هيفتح تفاصيلها على طول.',
    noVendor: 'بدون بائع',
    unknown: 'غير معروف'
  },
  en: {
    skip: 'Skip to the board',
    brandSub: 'Threat Board · CISA KEV',
    live: 'Live data',
    stale: 'Cached data',
    eyebrow: 'Open-source threat intelligence',
    heroTitle: 'Every actively exploited vulnerability, on one board.',
    heroLede: 'Live data from CISA\u2019s Known Exploited Vulnerabilities catalog, enriched with FIRST EPSS exploit-likelihood scores and NIST NVD CVSS detail. Search, filter, and understand the risk in seconds.',
    lookupLabel: 'Look up a vulnerability',
    lookupPlaceholder: 'CVE-2026-12345 or Cisco / Fortinet / Ivanti…',
    lookupBtn: 'Inspect',
    chartTimeline: 'Catalog additions by month',
    chartTimelineSub: 'Last 24 months',
    chartVendors: 'Most affected vendors',
    chartVendorsSub: 'Top 8 vendors by vulnerability count',
    chartRansom: 'Ransomware',
    chartRansomSub: 'Share linked to known ransomware campaigns',
    chartCwe: 'Most common weakness types',
    chartCweSub: 'CWE classes',
    searchPlaceholder: 'Search name, vendor, product, description…',
    filterRansomAll: 'All vulnerabilities',
    filterRansomYes: 'Ransomware-linked only',
    filterRansomNo: 'Without ransomware',
    sortAddedDesc: 'Newest added',
    sortAddedAsc: 'Oldest added',
    sortDueAsc: 'Closest due date',
    sortEpssDesc: 'Highest exploit likelihood',
    sortVendor: 'Vendor name',
    filterNew: 'New only (30 days)',
    reset: 'Reset',
    resultSuffix: 'results from the CISA KEV catalog',
    thCve: 'CVE',
    thName: 'Vulnerability',
    thVendor: 'Vendor / Product',
    thAdded: 'Added',
    thDue: 'Due',
    thRisk: 'Risk',
    emptyTitle: 'No matching results.',
    loadMore: 'Load more',
    methodTitle: 'How this board works',
    methodSub: 'A simple pipeline: no paid keys, no mock data.',
    m1t: '1 · Sources',
    m1d: 'The CISA KEV catalog of actively exploited vulnerabilities, FIRST EPSS exploit-likelihood scores, and NIST NVD CVSS detail. All free public APIs.',
    m2t: '2 · Pipeline',
    m2d: 'Cloudflare Pages Functions fetch and normalise each source, then cache it at the edge for six hours, so upstream sees roughly one request per region instead of one per visitor.',
    m3t: '3 · Limits',
    m3d: 'This is not a scanner: it only shows what is confirmed exploited in the wild. NVD without a key is rate-limited, so detail is fetched on demand and cached for a day.',
    footerRole: 'Design & build: security, data, cloud',
    footerNote: 'Public, free data sources. This board is an exploration tool, not a replacement for patch management in your organisation.',
    kpiTotal: 'Vulnerabilities in catalog',
    kpiTotalSub: '2021 to today',
    kpiNew30: 'Added in last 30 days',
    kpiNew30Sub: 'Current addition rate',
    kpiRansom: 'Ransomware-linked',
    kpiRansomSub: 'Confirmed use in ransomware campaigns',
    kpiNew7: 'Added in last 7 days',
    kpiNew7Sub: 'This week\u2019s addition rate',
    newBadge: 'New',
    kpiVendors: 'Distinct vendors',
    kpiVendorsSub: 'Across products and companies',
    updatedLabel: 'Catalog',
    showing: 'Showing',
    of: 'of',
    overdueBy: 'Overdue by',
    dueIn: 'Due in',
    dueToday: 'Due today',
    day: 'day',
    days: 'days',
    ransomKnown: 'Known ransomware',
    notInKev: 'This CVE is not in the CISA KEV catalog.',
    notInKevBody: 'There is no public evidence it is exploited in the wild. NVD and EPSS data below is shown when available.',
    secOverview: 'Description',
    secAction: 'Required action',
    secRisk: 'Risk assessment',
    secLinks: 'Source links',
    dueLabel: 'Remediation due',
    addedLabel: 'Added to catalog',
    ransomLabel: 'Ransomware campaigns',
    cweLabel: 'Weakness classes',
    epssLabel: 'EPSS · exploit likelihood',
    epssSub: 'Probability of exploitation in the next 30 days',
    cvssLabel: 'CVSS · severity',
    severity: 'Severity',
    score: 'Score',
    published: 'Published',
    lastModified: 'Last modified',
    references: 'References',
    nvdLink: 'NVD',
    cisaLink: 'CISA KEV',
    loading: 'Fetching data…',
    epssNone: 'No EPSS score for this CVE.',
    cvssNone: 'CVSS detail is not available from NVD right now.',
    nvdBusy: 'NVD is busy or rate-limited — try again shortly.',
    errorTitle: 'Could not load the CISA catalog.',
    errorRetry: 'Retry',
    riskCritical: 'Critical',
    riskHigh: 'High',
    riskMedium: 'Medium',
    riskLow: 'Low',
    searchHint: 'Type a CVE ID to open its detail directly.',
    noVendor: 'No vendor',
    unknown: 'Unknown'
  }
};

const t = (key) => (I18N[state.lang] && I18N[state.lang][key]) || (I18N.ar[key] ?? key);
const nf = new Intl.NumberFormat('en-US');
const fmtNum = (n) => nf.format(n);

const TODAY = new Date();
const todayISO = new Date(TODAY.getFullYear(), TODAY.getMonth(), TODAY.getDate()).toISOString().slice(0, 10);
const daysBetween = (a, b) => Math.round((Date.parse(b + 'T00:00:00Z') - Date.parse(a + 'T00:00:00Z')) / 86400000);
const addDaysISO = (iso, n) => {
  const d = new Date(iso + 'T00:00:00Z');
  d.setUTCDate(d.getUTCDate() + n);
  return d.toISOString().slice(0, 10);
};
const fmtDate = (iso, opts) => {
  if (!iso) return '—';
  const d = new Date(iso + 'T00:00:00Z');
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat(state.lang === 'ar' ? 'ar-EG-u-nu-latn' : 'en-GB',
    opts || { day: 'numeric', month: 'short', year: 'numeric' }).format(d);
};
const fmtStamp = (iso) => {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat(state.lang === 'ar' ? 'ar-EG-u-nu-latn' : 'en-GB',
    { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }).format(d);
};
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/* ---------------- data ---------------- */

async function loadCatalog() {
  state.loading = true;
  renderSkeleton();
  try {
    const res = await fetch('/api/kev', { headers: { accept: 'application/json' } });
    if (!res.ok) throw new Error('kev ' + res.status);
    const data = await res.json();
    state.catalog = {
      version: data.catalogVersion,
      released: data.dateReleased,
      fetchedAt: data.fetchedAt,
      count: data.count
    };
    state.items = (data.items || []).map((v) => ({
      ...v,
      ts: Date.parse(v.added + 'T00:00:00Z'),
      overdue: v.due < todayISO,
      daysLeft: v.due ? daysBetween(todayISO, v.due) : null
    }));
    buildFilterOptions();
    applyFilters();
    renderKpis();
    renderCharts();
    renderList();
    setLiveState();
  } catch (err) {
    console.error(err);
    showError();
  } finally {
    state.loading = false;
    $('#board').setAttribute('aria-busy', 'false');
  }
}

function setLiveState() {
  const pill = $('#livePill');
  const released = state.catalog && state.catalog.released ? new Date(state.catalog.released) : null;
  const stale = !released || (Date.now() - released.getTime()) > 7 * 86400000;
  pill.classList.toggle('stale', stale);
  const label = pill.querySelector('span');
  label.textContent = stale ? t('stale') : t('live');
  $('#updatedLine').textContent = state.catalog
    ? `${t('updatedLabel')} ${state.catalog.version} · ${fmtStamp(state.catalog.released)}`
    : '—';
}

/* ---------------- KPIs ---------------- */

function renderKpis() {
  const items = state.items;
  const total = items.length;
  const last30 = items.filter((v) => daysBetween(v.added, todayISO) <= 30).length;
  const ransom = items.filter((v) => v.ransom).length;
  const last7 = items.filter((v) => daysBetween(v.added, todayISO) <= 7).length;
  const vendors = new Set(items.map((v) => v.vendor)).size;

  const months = monthlyCounts(items, 12).map((m) => m.count);
  const max = Math.max(1, ...months);
  const spark = (values, color) => `<span class="kpi-spark" aria-hidden="true">${values
    .map((v) => `<i style="height:${Math.max(6, Math.round((v / max) * 100))}%;background:${color}"></i>`)
    .join('')}</span>`;

  const cards = [
    { label: t('kpiTotal'), value: fmtNum(total), sub: t('kpiTotalSub'), accent: 'var(--cyan)', spark: spark(months, 'var(--cyan)') },
    { label: t('kpiNew30'), value: fmtNum(last30), sub: t('kpiNew30Sub'), accent: 'var(--violet)', spark: spark(months, 'var(--violet)') },
    { label: t('kpiRansom'), value: fmtNum(ransom), sub: t('kpiRansomSub'), accent: 'var(--rose)', spark: spark(months.map((v, i) => (i % 2 ? v : v * 0.6)), 'var(--rose)') },
    { label: t('kpiNew7'), value: fmtNum(last7), sub: t('kpiNew7Sub'), accent: 'var(--amber)', spark: spark(months.map((v, i) => (i % 2 ? v * 0.35 : v)), 'var(--amber)') },
    { label: t('kpiVendors'), value: fmtNum(vendors), sub: t('kpiVendorsSub'), accent: 'var(--emerald)', spark: spark(months.map((v, i) => (i % 3 ? v * 0.4 : v)), 'var(--emerald)') }
  ];

  $('#kpis').innerHTML = cards.map((c) => `
    <article class="kpi" style="--accent:${c.accent}">
      <span class="kpi-label">${esc(c.label)}</span>
      <strong class="kpi-value">${esc(c.value)}</strong>
      <span class="kpi-sub">${esc(c.sub)}</span>
      ${c.spark}
    </article>`).join('');
}

function renderSkeleton() {
  $('#kpis').innerHTML = Array.from({ length: 5 }, () => `
    <article class="kpi is-loading" style="--accent:var(--line-2)">
      <span class="kpi-label">&nbsp;</span><strong class="kpi-value">000</strong><span class="kpi-sub">&nbsp;</span>
    </article>`).join('');
  $('#rows').innerHTML = Array.from({ length: 6 }, () => '<div class="skeleton-row"></div>').join('');
  $('#emptyState').hidden = true;
  $('#moreBtn').hidden = true;
}

/* ---------------- charts ---------------- */

function monthlyCounts(items, months) {
  const out = [];
  const base = new Date(TODAY.getFullYear(), TODAY.getMonth(), 1);
  for (let i = months - 1; i >= 0; i--) {
    const d = new Date(base.getFullYear(), base.getMonth() - i, 1);
    const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`;
    out.push({ key, label: `${String(d.getMonth() + 1).padStart(2, '0')}/${String(d.getFullYear()).slice(2)}`, count: 0 });
  }
  const index = new Map(out.map((m) => [m.key, m]));
  items.forEach((v) => {
    const m = index.get(v.added.slice(0, 7));
    if (m) m.count++;
  });
  return out;
}

function renderCharts() {
  const items = state.items;
  renderTimeline(items);
  renderVendors(items);
  renderRansom(items);
  renderCwe(items);
}

function renderTimeline(items) {
  const months = monthlyCounts(items, 24);
  const W = 640, H = 200, L = 30, R = 8, T = 14, B = 30;
  const iw = W - L - R, ih = H - T - B;
  const max = Math.max(1, ...months.map((m) => m.count));
  const bw = iw / months.length;
  const ticks = [0, Math.round(max / 2), max];
  const bars = months.map((m, i) => {
    const h = Math.max(2, Math.round((m.count / max) * ih));
    const x = L + i * bw + bw * 0.18;
    const w = bw * 0.64;
    const y = T + ih - h;
    return `<rect class="bar" x="${x.toFixed(1)}" y="${y}" width="${w.toFixed(1)}" height="${h}" rx="2" fill="url(#barGrad)">
      <title>${m.label}: ${m.count}</title></rect>
      ${i % 4 === 0 ? `<text x="${(x + w / 2).toFixed(1)}" y="${H - 10}" text-anchor="middle">${m.label}</text>` : ''}`;
  }).join('');
  const grid = ticks.map((v) => {
    const y = T + ih - (v / max) * ih;
    return `<line x1="${L}" x2="${W - R}" y1="${y}" y2="${y}" stroke="rgba(148,163,184,.12)" stroke-dasharray="3 4"/>
      <text x="${L - 6}" y="${y + 3}" text-anchor="end">${v}</text>`;
  }).join('');
  $('#chartTimeline').innerHTML = `<svg viewBox="0 0 ${W} ${H}" dir="ltr" role="img">
    <defs><linearGradient id="barGrad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#22d3ee" stop-opacity=".95"/><stop offset="1" stop-color="#22d3ee" stop-opacity=".28"/>
    </linearGradient></defs>
    ${grid}${bars}</svg>`;
}

function renderVendors(items) {
  const counts = new Map();
  items.forEach((v) => counts.set(v.vendor, (counts.get(v.vendor) || 0) + 1));
  const top = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  const W = 360, rowH = 26, T = 4, L = 118, R = 34;
  const H = T + top.length * rowH + 6;
  const max = Math.max(1, ...top.map((x) => x[1]));
  const rows = top.map(([name, n], i) => {
    const y = T + i * rowH;
    const w = Math.max(3, Math.round((n / max) * (W - L - R)));
    const label = name.length > 16 ? name.slice(0, 15) + '…' : name;
    return `<text x="${L - 8}" y="${y + 14}" text-anchor="end">${esc(label)}</text>
      <rect class="bar" x="${L}" y="${y + 4}" width="${w}" height="14" rx="4" fill="url(#vGrad)"><title>${esc(name)}: ${n}</title></rect>
      <text x="${L + w + 6}" y="${y + 14}">${n}</text>`;
  }).join('');
  $('#chartVendors').innerHTML = `<svg viewBox="0 0 ${W} ${H}" dir="ltr" role="img">
    <defs><linearGradient id="vGrad" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#a78bfa" stop-opacity=".9"/><stop offset="1" stop-color="#22d3ee" stop-opacity=".65"/>
    </linearGradient></defs>${rows}</svg>`;
}

function renderRansom(items) {
  const known = items.filter((v) => v.ransom).length;
  const total = items.length || 1;
  const pct = Math.round((known / total) * 100);
  const R = 54, C = 2 * Math.PI * R;
  const dash = (pct / 100) * C;
  $('#chartRansom').innerHTML = `<svg viewBox="0 0 150 150" dir="ltr" role="img" style="max-width:180px">
    <circle cx="75" cy="75" r="${R}" fill="none" stroke="rgba(148,163,184,.16)" stroke-width="13"/>
    <circle cx="75" cy="75" r="${R}" fill="none" stroke="url(#rGrad)" stroke-width="13" stroke-linecap="round"
      stroke-dasharray="${dash.toFixed(1)} ${(C - dash).toFixed(1)}" transform="rotate(-90 75 75)"/>
    <defs><linearGradient id="rGrad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#fb7185"/><stop offset="1" stop-color="#fbbf24"/></linearGradient></defs>
    <text x="75" y="72" text-anchor="middle" style="font-size:22px;font-weight:700;fill:#e9eff8">${pct}%</text>
    <text x="75" y="90" text-anchor="middle" style="font-size:9px;fill:#93a3b8">${known} / ${items.length}</text>
  </svg>
  <div class="legend">
    <span><i style="background:var(--rose)"></i>${esc(t('ransomKnown'))} · ${fmtNum(known)}</span>
    <span><i style="background:rgba(148,163,184,.35)"></i>${esc(t('unknown'))} · ${fmtNum(items.length - known)}</span>
  </div>`;
}

function renderCwe(items) {
  const counts = new Map();
  items.forEach((v) => (v.cwes || []).forEach((c) => counts.set(c, (counts.get(c) || 0) + 1)));
  const top = [...counts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
  const W = 420, rowH = 26, T = 4, L = 86, R = 40;
  const H = T + top.length * rowH + 6;
  const max = Math.max(1, ...top.map((x) => x[1]));
  const rows = top.map(([name, n], i) => {
    const y = T + i * rowH;
    const w = Math.max(3, Math.round((n / max) * (W - L - R)));
    return `<text x="${L - 8}" y="${y + 14}" text-anchor="end">${esc(name)}</text>
      <rect class="bar" x="${L}" y="${y + 4}" width="${w}" height="14" rx="4" fill="url(#cGrad)"><title>${esc(name)}: ${n}</title></rect>
      <text x="${L + w + 6}" y="${y + 14}">${n}</text>`;
  }).join('');
  $('#chartCwe').innerHTML = `<svg viewBox="0 0 ${W} ${H}" dir="ltr" role="img">
    <defs><linearGradient id="cGrad" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0" stop-color="#34d399" stop-opacity=".85"/><stop offset="1" stop-color="#22d3ee" stop-opacity=".55"/>
    </linearGradient></defs>${rows || '<text x="0" y="20">—</text>'}</svg>`;
}

/* ---------------- filters & list ---------------- */

function buildFilterOptions() {
  const years = [...new Set(state.items.map((v) => v.added.slice(0, 4)))].sort().reverse();
  const vendorCounts = new Map();
  state.items.forEach((v) => vendorCounts.set(v.vendor, (vendorCounts.get(v.vendor) || 0) + 1));
  const vendors = [...vendorCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 60).map((x) => x[0]);

  $('#yearSelect').innerHTML = `<option value="">${esc(state.lang === 'ar' ? 'كل السنوات' : 'All years')}</option>` +
    years.map((y) => `<option value="${y}">${y}</option>`).join('');
  $('#vendorSelect').innerHTML = `<option value="">${esc(state.lang === 'ar' ? 'كل البائعين' : 'All vendors')}</option>` +
    vendors.map((v) => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
  $('#yearSelect').value = state.filters.year;
  $('#vendorSelect').value = state.filters.vendor;
}

function applyFilters() {
  const f = state.filters;
  const q = f.q.trim().toLowerCase();
  let list = state.items.filter((v) => {
    if (f.ransom === 'yes' && !v.ransom) return false;
    if (f.ransom === 'no' && v.ransom) return false;
    if (f.year && !v.added.startsWith(f.year)) return false;
    if (f.vendor && v.vendor !== f.vendor) return false;
    if (f.newOnly && daysBetween(v.added, todayISO) > 30) return false;
    if (q) {
      const hay = `${v.cve} ${v.vendor} ${v.product} ${v.name} ${v.desc}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const sorters = {
    'added-desc': (a, b) => b.ts - a.ts || a.cve.localeCompare(b.cve),
    'added-asc': (a, b) => a.ts - b.ts || a.cve.localeCompare(b.cve),
    'due-asc': (a, b) => (a.due || '9999').localeCompare(b.due || '9999'),
    'vendor-asc': (a, b) => a.vendor.localeCompare(b.vendor) || b.ts - a.ts,
    'epss-desc': (a, b) => (state.epss.get(b.cve)?.epss ?? -1) - (state.epss.get(a.cve)?.epss ?? -1) || b.ts - a.ts
  };
  list.sort(sorters[f.sort] || sorters['added-desc']);
  state.view = list;
  state.page = 1;
  renderList();
}

function dueBadge(v) {
  if (!v.due) return '';
  if (v.overdue) {
    const d = Math.abs(v.daysLeft);
    return `<span class="badge overdue">${esc(t('overdueBy'))} ${d} ${esc(t('days'))}</span>`;
  }
  if (v.daysLeft === 0) return `<span class="badge soon">${esc(t('dueToday'))}</span>`;
  if (v.daysLeft <= 21) return `<span class="badge soon">${esc(t('dueIn'))} ${v.daysLeft} ${esc(t('days'))}</span>`;
  return `<span class="badge ok">${esc(t('dueIn'))} ${v.daysLeft} ${esc(t('days'))}</span>`;
}

function epssBadge(cve) {
  const s = state.epss.get(cve);
  if (!s) return '';
  const pct = (s.epss * 100).toFixed(1);
  return `<span class="badge epss" title="EPSS ${pct}% · p${(s.percentile * 100).toFixed(0)}">EPSS ${pct}%</span>`;
}

function rowHtml(v) {
  return `<button class="row" data-cve="${esc(v.cve)}" type="button">
    <span class="row-main">
      <span class="row-cve">${esc(v.cve)}</span>
      <span class="row-name">${esc(v.name)}</span>
      <span class="row-meta">${esc(v.vendor)}${v.product ? ' · ' + esc(v.product) : ''}</span>
    </span>
    <span class="row-side">
      <span class="row-date">${esc(v.added)}</span>
      <span class="badges">
        ${daysBetween(v.added, todayISO) <= 30 ? `<span class="badge new">${esc(t('newBadge'))}</span>` : ''}
        ${v.ransom ? `<span class="badge ransom">${esc(t('ransomKnown'))}</span>` : ''}
        ${epssBadge(v.cve)}
      </span>
    </span>
  </button>`;
}

function renderList() {
  const shown = state.view.slice(0, state.page * state.perPage);
  $('#rows').innerHTML = shown.map(rowHtml).join('');
  $('#emptyState').hidden = state.view.length > 0;
  $('#moreBtn').hidden = shown.length >= state.view.length;
  $('#moreBtn').textContent = `${t('loadMore')} (${fmtNum(Math.max(0, state.view.length - shown.length))})`;
  $('#resultCount').textContent = fmtNum(state.view.length);
  hydrateEpss(shown.map((v) => v.cve));
}

async function hydrateEpss(cves) {
  const missing = cves.filter((c) => !state.epss.has(c));
  if (!missing.length) return;
  for (let i = 0; i < missing.length; i += 100) {
    const batch = missing.slice(i, i + 100);
    try {
      const res = await fetch('/api/epss?cve=' + encodeURIComponent(batch.join(',')));
      if (!res.ok) continue;
      const data = await res.json();
      Object.entries(data.scores || {}).forEach(([cve, s]) => state.epss.set(cve, s));
    } catch { /* EPSS is an enrichment: never block the board on it */ }
  }
  // refresh badges in place
  $$('.row').forEach((row) => {
    const cve = row.dataset.cve;
    const s = state.epss.get(cve);
    const badges = row.querySelector('.badges');
    if (!s || !badges || badges.querySelector('.epss')) return;
    badges.insertAdjacentHTML('beforeend', epssBadge(cve));
  });
}

/* ---------------- drawer ---------------- */

function openDrawer(cve, push = true) {
  const item = state.items.find((v) => v.cve.toUpperCase() === String(cve).toUpperCase());
  state.openCve = cve.toUpperCase();
  const drawer = $('#drawer');
  const scrim = $('#scrim');
  drawer.hidden = false;
  scrim.hidden = false;
  requestAnimationFrame(() => drawer.classList.add('open'));
  document.body.style.overflow = 'hidden';
  $('#drawerCve').textContent = state.openCve;
  $('#drawerTitle').textContent = item ? item.name : state.openCve;
  $('#drawerBody').innerHTML = item ? drawerBody(item) : `
    <div class="dsec"><div class="notice">${esc(t('notInKev'))} ${esc(t('notInKevBody'))}</div></div>
    <div class="dsec" id="nvdSection"><span class="loading"><span class="spinner"></span>${esc(t('loading'))}</span></div>`;
  if (push) history.replaceState(null, '', '#/cve/' + state.openCve);
  hydrateEpss([state.openCve]);
  loadNvd(state.openCve);
  $('#closeDrawer').focus({ preventScroll: true });
}

function drawerBody(v) {
  return `
  <div class="dsec">
    <h3>${esc(t('secOverview'))}</h3>
    <p>${esc(v.desc || '—')}</p>
  </div>
  <div class="dsec">
    <h3>${esc(t('secAction'))}</h3>
    <p>${esc(v.action || '—')}</p>
  </div>
  <div class="dsec">
    <h3>${esc(t('secRisk'))}</h3>
    <div class="dgrid">
      <div class="dcell"><span>${esc(t('addedLabel'))}</span><strong>${esc(v.added)}</strong></div>
      <div class="dcell"><span>${esc(t('dueLabel'))}</span><strong>${esc(v.due || '—')}</strong></div>
      <div class="dcell"><span>${esc(t('ransomLabel'))}</span><strong>${v.ransom ? esc(t('ransomKnown')) : '—'}</strong></div>
      <div class="dcell"><span>${esc(t('cweLabel'))}</span><strong>${esc((v.cwes || []).join(', ') || '—')}</strong></div>
    </div>
    <p style="margin-top:8px">${dueBadge(v)}</p>
    <div class="dsec" id="epssSection" style="margin-top:14px">
      <h3>${esc(t('epssLabel'))}</h3>
      <div id="epssBox"><span class="loading"><span class="spinner"></span>${esc(t('loading'))}</span></div>
    </div>
    <div class="dsec" id="nvdSection">
      <h3>${esc(t('cvssLabel'))}</h3>
      <div id="nvdBox"><span class="loading"><span class="spinner"></span>${esc(t('loading'))}</span></div>
    </div>
  </div>
  <div class="dsec">
    <h3>${esc(t('secLinks'))}</h3>
    <div class="dlinks">
      <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cve)}" target="_blank" rel="noopener">${esc(t('nvdLink'))} ↗</a>
      <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener">${esc(t('cisaLink'))} ↗</a>
    </div>
  </div>`;
}

function closeDrawer() {
  const drawer = $('#drawer');
  drawer.classList.remove('open');
  $('#scrim').hidden = true;
  document.body.style.overflow = '';
  state.openCve = null;
  history.replaceState(null, '', location.pathname + location.search);
  setTimeout(() => { if (!drawer.classList.contains('open')) drawer.hidden = true; }, 260);
}

async function loadNvd(cve) {
  const box = () => $('#nvdBox');
  try {
    const res = await fetch('/api/cve?id=' + encodeURIComponent(cve));
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error === 'nvd_rate_limited' ? t('nvdBusy') : (data.message || t('cvssNone')));
    if (!box()) return;
    const m = data.cvss;
    const sev = m ? (m.severity || '').toLowerCase() : '';
    const sevLabel = sev === 'critical' ? t('riskCritical') : sev === 'high' ? t('riskHigh') : sev === 'medium' ? t('riskMedium') : sev === 'low' ? t('riskLow') : '—';
    box().innerHTML = m ? `
      <div class="dgrid">
        <div class="dcell"><span>${esc(t('score'))}</span><strong>${esc(m.score.toFixed(1))} · ${esc(sevLabel)}</strong></div>
        <div class="dcell"><span>${esc(t('severity'))}</span><strong>${esc(m.version || 'CVSS')}</strong></div>
      </div>
      <p class="mono" style="font-size:11.5px;color:var(--muted);margin-top:8px;word-break:break-all">${esc(m.vector || '')}</p>
      <div class="meter"><i style="width:${Math.min(100, (m.score / 10) * 100)}%"></i></div>
      ${data.published ? `<p style="font-size:11.5px;color:var(--dim);margin-top:8px">${esc(t('published'))}: ${esc(fmtStamp(data.published))}</p>` : ''}
      ${data.references && data.references.length ? `<p style="font-size:12px;margin-top:8px">${esc(t('references'))}: <a href="${esc(data.references[0])}" target="_blank" rel="noopener">${esc(new URL(data.references[0]).hostname)}</a></p>` : ''}
    ` : `<p style="color:var(--muted);font-size:13px">${esc(t('cvssNone'))}</p>`;
    const epssBox = $('#epssBox');
    if (epssBox) renderEpssBox(cve);
  } catch (err) {
    if (box()) box().innerHTML = `<p style="color:var(--amber);font-size:13px">${esc(err.message || t('cvssNone'))}</p>`;
  }
}

function renderEpssBox(cve) {
  const box = $('#epssBox');
  if (!box) return;
  const s = state.epss.get(cve);
  if (!s) {
    box.innerHTML = `<p style="color:var(--muted);font-size:13px">${esc(t('epssNone'))}</p>`;
    return;
  }
  const pct = (s.epss * 100).toFixed(2);
  const rank = (s.percentile * 100).toFixed(0);
  box.innerHTML = `
    <div class="dgrid">
      <div class="dcell"><span>${esc(t('epssLabel'))}</span><strong>${pct}%</strong></div>
      <div class="dcell"><span>Percentile</span><strong>p${rank}</strong></div>
    </div>
    <div class="meter"><i style="width:${Math.max(2, Math.min(100, s.epss * 100))}%"></i></div>
    <p style="font-size:11.5px;color:var(--dim);margin-top:6px">${esc(t('epssSub'))}${s.date ? ' · ' + esc(s.date) : ''}</p>`;
}

/* ---------------- search / lookup ---------------- */

function runLookup(raw) {
  const value = String(raw || '').trim();
  if (!value) return;
  if (/^cve-\d{4}-\d{4,}$/i.test(value)) {
    openDrawer(value.toUpperCase());
    return;
  }
  state.filters.q = value;
  $('#searchInput').value = value;
  applyFilters();
  $('#board').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

/* ---------------- errors ---------------- */

function showError() {
  $('#kpis').innerHTML = `<article class="kpi" style="--accent:var(--rose);grid-column:1/-1">
    <span class="kpi-label">${esc(t('errorTitle'))}</span>
    <span class="kpi-sub" style="margin-top:6px">CISA KEV · /api/kev</span>
  </article>`;
  $('#rows').innerHTML = '';
  $('#emptyState').hidden = false;
  $('#emptyState').innerHTML = `<p>${esc(t('errorTitle'))}</p><button class="btn ghost" id="retryBtn" type="button">${esc(t('errorRetry'))}</button>`;
  const retry = $('#retryBtn');
  if (retry) retry.addEventListener('click', () => {
    $('#emptyState').innerHTML = `<p>${esc(t('emptyTitle'))}</p><button class="btn ghost" id="emptyReset" type="button">${esc(t('reset'))}</button>`;
    bindEmptyReset();
    loadCatalog();
  });
  toast(t('errorTitle'));
}

let toastTimer;
function toast(msg) {
  const el = $('#toast');
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 3200);
}

/* ---------------- i18n ---------------- */

function applyI18n() {
  document.documentElement.lang = state.lang;
  document.documentElement.dir = state.lang === 'ar' ? 'rtl' : 'ltr';
  $$('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
  $$('[data-i18n-placeholder]').forEach((el) => { el.placeholder = t(el.dataset.i18nPlaceholder); });
  $('#langBtn').textContent = state.lang === 'ar' ? 'EN' : 'ع';
  $('#langBtn').setAttribute('aria-label', state.lang === 'ar' ? 'Switch to English' : 'التبديل إلى العربية');
  buildFilterOptions();
  $('#ransomSelect').value = state.filters.ransom;
  $('#sortSelect').value = state.filters.sort;
  $('#overdueToggle').checked = state.filters.newOnly;
  $('#searchInput').value = state.filters.q;
}

function toggleLang() {
  state.lang = state.lang === 'ar' ? 'en' : 'ar';
  applyI18n();
  if (state.items.length) {
    renderKpis();
    renderCharts();
    renderList();
    setLiveState();
  }
  if (state.openCve) {
    const item = state.items.find((v) => v.cve === state.openCve);
    $('#drawerTitle').textContent = item ? item.name : state.openCve;
    if (item) {
      const nvdHtml = $('#nvdBox') ? $('#nvdBox').innerHTML : '';
      $('#drawerBody').innerHTML = drawerBody(item);
      if ($('#nvdBox') && nvdHtml) $('#nvdBox').innerHTML = nvdHtml;
      renderEpssBox(state.openCve);
    }
  }
}

/* ---------------- wiring ---------------- */

function bindEmptyReset() {
  const btn = $('#emptyReset');
  if (btn) btn.addEventListener('click', resetFilters);
}

function resetFilters() {
  state.filters = { q: '', ransom: '', year: '', vendor: '', sort: 'added-desc', newOnly: false };
  $('#searchInput').value = '';
  $('#ransomSelect').value = '';
  $('#yearSelect').value = '';
  $('#vendorSelect').value = '';
  $('#sortSelect').value = 'added-desc';
  $('#overdueToggle').checked = false;
  applyFilters();
}

function wire() {
  let debounce;
  $('#searchInput').addEventListener('input', (e) => {
    clearTimeout(debounce);
    const val = e.target.value;
    debounce = setTimeout(() => {
      if (/^cve-\d{4}-\d{4,}$/i.test(val.trim())) { openDrawer(val.trim()); return; }
      state.filters.q = val;
      applyFilters();
    }, 160);
  });
  $('#ransomSelect').addEventListener('change', (e) => { state.filters.ransom = e.target.value; applyFilters(); });
  $('#yearSelect').addEventListener('change', (e) => { state.filters.year = e.target.value; applyFilters(); });
  $('#vendorSelect').addEventListener('change', (e) => { state.filters.vendor = e.target.value; applyFilters(); });
  $('#sortSelect').addEventListener('change', (e) => { state.filters.sort = e.target.value; applyFilters(); });
  $('#overdueToggle').addEventListener('change', (e) => { state.filters.newOnly = e.target.checked; applyFilters(); });
  $('#resetBtn').addEventListener('click', resetFilters);
  bindEmptyReset();
  $('#moreBtn').addEventListener('click', () => { state.page++; renderList(); });
  $('#rows').addEventListener('click', (e) => {
    const row = e.target.closest('.row');
    if (row) openDrawer(row.dataset.cve);
  });
  $('#closeDrawer').addEventListener('click', closeDrawer);
  $('#scrim').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && state.openCve) closeDrawer(); });
  $('#cveForm').addEventListener('submit', (e) => { e.preventDefault(); runLookup($('#cveInput').value); });
  $('#langBtn').addEventListener('click', toggleLang);
}

function boot() {
  const hash = location.hash.match(/^#\/cve\/(CVE-\d{4}-\d{4,})$/i);
  wire();
  applyI18n();
  loadCatalog().then(() => {
    if (hash) openDrawer(hash[1].toUpperCase(), false);
  });
}

boot();
