/**
 * Deterministik e-posta & DNS güvenlik denetimi: SPF (özyinelemeli lookup sayımı),
 * DMARC, DKIM selector taraması ve şeffaf kurallara dayalı 0–100 skor.
 */
import { resolveTxt, type LookupResult, type GroupKey, type TxtLookup } from './dns';
import { detectProviders, suggestedSpfMechanisms, type ProviderHit } from './providers';

/* ================= SPF ================= */

export type SpfQualifier = '+' | '-' | '~' | '?';

export interface SpfTerm {
  raw: string;
  qualifier: SpfQualifier;
  /** include, a, mx, ptr, ip4, ip6, exists, all, redirect, exp, (bilinmeyen) */
  mechanism: string;
  value: string;
  /** RFC 7208 §4.6.4: DNS lookup sayılan terim mi? */
  countsLookup: boolean;
}

export interface SpfRecord {
  raw: string;
  terms: SpfTerm[];
  all: SpfQualifier | null;
  redirect: string | null;
  warnings: string[];
}

const LOOKUP_MECHS = new Set(['include', 'a', 'mx', 'ptr', 'exists', 'redirect']);
const KNOWN_MECHS = new Set(['include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists', 'all', 'redirect', 'exp']);

export const isSpf = (txt: string) => /^v=spf1(\s|$)/i.test(txt.trim());

export function parseSpf(raw: string): SpfRecord {
  const warnings: string[] = [];
  const tokens = raw.trim().split(/\s+/).slice(1);
  const terms: SpfTerm[] = [];
  let all: SpfQualifier | null = null;
  let redirect: string | null = null;
  for (const tok of tokens) {
    let t = tok;
    let qualifier: SpfQualifier = '+';
    if (/^[+\-~?]/.test(t)) {
      qualifier = t[0] as SpfQualifier;
      t = t.slice(1);
    }
    let mechanism: string;
    let value = '';
    const eq = t.indexOf('=');
    const colon = t.indexOf(':');
    if (eq > 0 && (colon < 0 || eq < colon)) {
      mechanism = t.slice(0, eq).toLowerCase();
      value = t.slice(eq + 1);
    } else if (colon > 0) {
      mechanism = t.slice(0, colon).toLowerCase();
      value = t.slice(colon + 1);
    } else {
      const slash = t.indexOf('/');
      mechanism = (slash > 0 ? t.slice(0, slash) : t).toLowerCase();
      value = slash > 0 ? t.slice(slash) : '';
    }
    if (!KNOWN_MECHS.has(mechanism)) warnings.push(`Tanınmayan terim: "${tok}"`);
    if (mechanism === 'all') all = qualifier;
    if (mechanism === 'redirect') redirect = value.toLowerCase();
    if (mechanism === 'ptr') warnings.push('ptr mekanizması RFC 7208 ile önerilmiyor; yavaş ve güvenilmez.');
    terms.push({ raw: tok, qualifier, mechanism, value, countsLookup: LOOKUP_MECHS.has(mechanism) });
  }
  if (all && redirect) warnings.push('"all" varken redirect= yok sayılır.');
  const allIdx = terms.findIndex((x) => x.mechanism === 'all');
  if (allIdx >= 0 && allIdx < terms.length - 1 && terms.slice(allIdx + 1).some((x) => x.mechanism !== 'exp'))
    warnings.push('"all" sonrasındaki terimler hiçbir zaman değerlendirilmez.');
  return { raw, terms, all, redirect: all ? null : redirect, warnings };
}

export interface SpfNode {
  domain: string;
  via: string; // "root", "include", "redirect"
  record: SpfRecord | null;
  /** Bu düğümdeki lookup sayan terim sayısı (alt düğümler hariç). */
  ownLookups: number;
  children: SpfNode[];
  error?: string;
  void?: boolean;
}

export interface SpfAnalysis {
  found: boolean;
  multiple: boolean;
  records: string[];
  root: SpfNode | null;
  totalLookups: number;
  voidLookups: number;
  includes: string[];
  truncated: boolean;
}

const MAX_SPF_FETCH = 30;

export async function analyzeSpf(domain: string, txt: string[], signal?: AbortSignal): Promise<SpfAnalysis> {
  const records = txt.filter(isSpf);
  if (!records.length)
    return { found: false, multiple: false, records, root: null, totalLookups: 0, voidLookups: 0, includes: [], truncated: false };

  let voidLookups = 0;
  let truncated = false;
  const includes: string[] = [];
  // Aynı include birden çok dalda geçebilir: RFC 7208'e göre her değerlendirme lookup sayar,
  // ama ağ isteğini tekrar atmaya gerek yok.
  const cache = new Map<string, Promise<TxtLookup>>();
  const fetchTxt = (name: string): Promise<TxtLookup> | null => {
    const hit = cache.get(name);
    if (hit) return hit;
    if (cache.size >= MAX_SPF_FETCH) return null;
    const p = resolveTxt(name, signal);
    cache.set(name, p);
    return p;
  };

  const build = async (d: string, via: string, record: SpfRecord, ancestors: Set<string>): Promise<SpfNode> => {
    const node: SpfNode = { domain: d, via, record, ownLookups: record.terms.filter((t) => t.countsLookup).length, children: [] };
    const targets = record.terms
      .filter((t) => t.mechanism === 'include' || (t.mechanism === 'redirect' && record.redirect))
      .map((t) => ({ via: t.mechanism, name: t.value.toLowerCase() }))
      .filter((t) => t.name && !t.name.includes('%{')); // makro içerenler çözülemez
    const children = await Promise.all(
      targets.map(async (t): Promise<SpfNode> => {
        includes.push(t.name);
        if (ancestors.has(t.name)) return { domain: t.name, via: t.via, record: null, ownLookups: 0, children: [], error: 'Döngü: bu alan zaten zincirde.' };
        const pending = fetchTxt(t.name);
        if (!pending) {
          truncated = true;
          return { domain: t.name, via: t.via, record: null, ownLookups: 0, children: [], error: 'Sorgu sınırı aşıldı, açılmadı.' };
        }
        const res: TxtLookup = await pending;
        const spf = res.values.filter(isSpf);
        if (res.state === 'nxdomain' || (res.state === 'noerror' && spf.length === 0)) {
          voidLookups++;
          return { domain: t.name, via: t.via, record: null, ownLookups: 0, children: [], void: true, error: res.state === 'nxdomain' ? 'NXDOMAIN (void lookup)' : 'SPF kaydı yok (void lookup)' };
        }
        if (res.state !== 'noerror') return { domain: t.name, via: t.via, record: null, ownLookups: 0, children: [], error: `Çözülemedi: ${res.state}` };
        if (spf.length > 1) return { domain: t.name, via: t.via, record: parseSpf(spf[0]!), ownLookups: 0, children: [], error: 'Birden fazla SPF kaydı (permerror)' };
        return build(t.name, t.via, parseSpf(spf[0]!), new Set([...ancestors, t.name]));
      }),
    );
    node.children = children;
    return node;
  };

  const root = await build(domain, 'root', parseSpf(records[0]!), new Set([domain.toLowerCase()]));
  const total = (n: SpfNode): number => n.ownLookups + n.children.reduce((s, c) => s + total(c), 0);
  return {
    found: true,
    multiple: records.length > 1,
    records,
    root,
    totalLookups: total(root),
    voidLookups,
    includes: [...new Set(includes)],
    truncated,
  };
}

/* ================= DMARC ================= */

export interface DmarcAnalysis {
  found: boolean;
  multiple: boolean;
  raw: string | null;
  tags: Record<string, string>;
  policy: 'none' | 'quarantine' | 'reject' | null;
  subdomainPolicy: string | null;
  pct: number;
  rua: string[];
  ruf: string[];
  warnings: string[];
}

export function analyzeDmarc(txt: string[]): DmarcAnalysis {
  const recs = txt.filter((t) => /^v=DMARC1\s*(;|$)/i.test(t.trim()));
  const empty: DmarcAnalysis = { found: false, multiple: false, raw: null, tags: {}, policy: null, subdomainPolicy: null, pct: 100, rua: [], ruf: [], warnings: [] };
  if (!recs.length) {
    if (txt.some((t) => /dmarc/i.test(t))) empty.warnings.push('"_dmarc" altında TXT var ama "v=DMARC1" ile başlamıyor; alıcılar yok sayar.');
    return empty;
  }
  const raw = recs[0]!;
  const tags: Record<string, string> = {};
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
  }
  const warnings: string[] = [];
  const pRaw = (tags.p ?? '').toLowerCase();
  const policy = pRaw === 'none' || pRaw === 'quarantine' || pRaw === 'reject' ? pRaw : null;
  if (!policy) warnings.push(tags.p ? `Geçersiz p= değeri: "${tags.p}"` : 'Zorunlu p= etiketi eksik; kayıt geçersiz.');
  const pct = tags.pct !== undefined ? Number(tags.pct) : 100;
  if (tags.pct !== undefined && (!Number.isFinite(pct) || pct < 0 || pct > 100)) warnings.push(`pct=${tags.pct} geçersiz.`);
  else if (pct < 100 && policy && policy !== 'none') warnings.push(`pct=${pct}: politika postaların yalnızca %${pct}'ine uygulanıyor.`);
  const uris = (v?: string) => (v ? v.split(',').map((s) => s.trim()).filter(Boolean) : []);
  const rua = uris(tags.rua);
  const ruf = uris(tags.ruf);
  for (const u of [...rua, ...ruf]) if (!/^mailto:/i.test(u)) warnings.push(`Rapor adresi mailto: ile başlamalı: ${u}`);
  if (recs.length > 1) warnings.push('Birden fazla DMARC kaydı var; alıcılar hiçbirini uygulamaz.');
  return {
    found: true,
    multiple: recs.length > 1,
    raw,
    tags,
    policy,
    subdomainPolicy: tags.sp ?? null,
    pct: Number.isFinite(pct) ? pct : 100,
    rua,
    ruf,
    warnings,
  };
}

/* ================= DKIM ================= */

export const DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 'mail', 'cf2024-1'] as const;

export interface DkimHit {
  selector: string;
  name: string;
  state: 'found' | 'revoked' | 'none' | 'error';
  keyType?: string;
  bits?: number;
  raw?: string;
  ms: number;
  note?: string;
}

function estimateRsaBits(b64: string): number | undefined {
  const clean = b64.replace(/\s+/g, '');
  if (!clean) return undefined;
  const bytes = Math.floor((clean.length * 3) / 4) - (clean.endsWith('==') ? 2 : clean.endsWith('=') ? 1 : 0);
  // SubjectPublicKeyInfo DER boyutları: 1024→162, 2048→294, 3072→422, 4096→550 bayt
  if (bytes <= 100) return 512;
  if (bytes <= 180) return 1024;
  if (bytes <= 310) return 2048;
  if (bytes <= 440) return 3072;
  return 4096;
}

export async function scanDkim(domain: string, signal?: AbortSignal): Promise<DkimHit[]> {
  const settled = await Promise.allSettled(
    DKIM_SELECTORS.map(async (selector): Promise<DkimHit> => {
      const name = `${selector}._domainkey.${domain}`;
      const res = await resolveTxt(name, signal);
      if (res.state !== 'noerror' && res.state !== 'nxdomain')
        return { selector, name, state: 'error', ms: res.ms, note: res.state };
      const rec = res.values.find((v) => /(^|;)\s*(v=DKIM1|k=|p=)/i.test(v));
      if (!rec) return { selector, name, state: 'none', ms: res.ms };
      const tags = Object.fromEntries(
        rec.split(';').map((p) => {
          const i = p.indexOf('=');
          return i < 0 ? [p.trim(), ''] : [p.slice(0, i).trim().toLowerCase(), p.slice(i + 1).trim()];
        }),
      ) as Record<string, string>;
      const keyType = (tags.k ?? 'rsa').toLowerCase();
      const p = tags.p ?? '';
      if (!p) return { selector, name, state: 'revoked', keyType, raw: rec, ms: res.ms, note: 'p= boş: anahtar iptal edilmiş.' };
      const bits = keyType === 'ed25519' ? 256 : estimateRsaBits(p);
      const note = keyType === 'rsa' && bits !== undefined && bits < 2048 ? `${bits} bit RSA zayıf; 2048 bit önerilir.` : undefined;
      return { selector, name, state: 'found', keyType, bits, raw: rec, ms: res.ms, note };
    }),
  );
  return settled.map((s, i) =>
    s.status === 'fulfilled'
      ? s.value
      : { selector: DKIM_SELECTORS[i]!, name: `${DKIM_SELECTORS[i]}._domainkey.${domain}`, state: 'error' as const, ms: 0, note: String(s.reason) },
  );
}

/* ================= Toplu denetim + skor ================= */

export type RuleStatus = 'pass' | 'warn' | 'fail' | 'skip';

export interface ScoreRule {
  id: string;
  group: 'DNS' | 'E-posta';
  title: string;
  earned: number;
  max: number;
  status: RuleStatus;
  /** Tek cümlelik açıklama. */
  detail: string;
  /** Kopyalanabilir örnek kayıt (zone-file satırı). */
  fix?: string;
}

export interface AuditResult {
  spf: SpfAnalysis;
  dmarc: DmarcAnalysis;
  providers: ProviderHit[];
  rules: ScoreRule[];
  score: number;
  mx: string[];
}

const valuesOf = (lr: LookupResult, key: GroupKey): string[] => {
  const g = lr.groups.find((x) => x.key === key);
  if (!g) return [];
  // İki resolver'ın birleşimi: yayılım farkında bile her iki tarafın gördüğünü değerlendir.
  return [...new Set([...g.results.cloudflare.answers, ...g.results.google.answers].map((a) => a.value))];
};

export async function runAudit(lr: LookupResult, signal?: AbortSignal): Promise<AuditResult> {
  const d = lr.domain;
  const txt = valuesOf(lr, 'TXT');
  const mx = valuesOf(lr, 'MX');
  const ns = valuesOf(lr, 'NS');
  const caa = valuesOf(lr, 'CAA');
  const spf = await analyzeSpf(d, txt, signal);
  const dmarc = analyzeDmarc(valuesOf(lr, 'DMARC'));
  const providers = detectProviders({
    ns, mx, txt, caa,
    spfIncludes: spf.includes,
    cname: [...valuesOf(lr, 'CNAME'), ...lr.groups.flatMap((g) => [...g.results.cloudflare.chain, ...g.results.google.chain].map((c) => c.value))],
    a: valuesOf(lr, 'A'),
    aaaa: valuesOf(lr, 'AAAA'),
  });
  const rules = scoreRules(lr, { spf, dmarc, providers, mx, ns, caa });
  const score = rules.reduce((s, r) => s + r.earned, 0);
  return { spf, dmarc, providers, rules, score, mx };
}

interface RuleCtx {
  spf: SpfAnalysis;
  dmarc: DmarcAnalysis;
  providers: ProviderHit[];
  mx: string[];
  ns: string[];
  caa: string[];
}

/**
 * Ağırlıklar (toplam 100):
 *  DNS     — NS yedekliliği 10 · DNSSEC 15 · CAA 10 · SOA serial tutarlılığı 5
 *  E-posta — MX 5 · SPF varlığı 10 · SPF all 10 · SPF lookup 5 · DMARC varlığı 10 · DMARC politika 15 · DMARC rua 5
 */
export function scoreRules(lr: LookupResult, c: RuleCtx): ScoreRule[] {
  const d = lr.domain;
  const R: ScoreRule[] = [];
  const nullMx = c.mx.length === 1 && /^0 \.?$/.test(c.mx[0]!.trim());

  // --- NS
  const nsCount = c.ns.length;
  R.push(
    nsCount >= 2
      ? { id: 'ns', group: 'DNS', title: 'NS yedekliliği', earned: 10, max: 10, status: 'pass', detail: `${nsCount} yetkili ad sunucusu var; biri düşse de bölge çözülür.` }
      : nsCount === 1
        ? { id: 'ns', group: 'DNS', title: 'NS yedekliliği', earned: 4, max: 10, status: 'warn', detail: 'Tek ad sunucusu var; o sunucu düşerse alan adı tamamen çözülemez.', fix: `${d}.\t86400\tIN\tNS\tns2.<sağlayıcı>.` }
        : { id: 'ns', group: 'DNS', title: 'NS yedekliliği', earned: 0, max: 10, status: 'fail', detail: 'Apex için NS kaydı alınamadı; alan adı alt alan olabilir ya da yetki devri bozuk.' },
  );

  // --- DNSSEC
  const ds = lr.dnssec;
  R.push(
    ds.state === 'validated'
      ? { id: 'dnssec', group: 'DNS', title: 'DNSSEC', earned: 15, max: 15, status: 'pass', detail: 'Resolver AD=1 döndürdü; DNS yanıtları sahteciliğe karşı imzalı.' }
      : ds.state === 'bogus'
        ? { id: 'dnssec', group: 'DNS', title: 'DNSSEC', earned: 0, max: 15, status: 'fail', detail: 'İmza zinciri bozuk: doğrulayan resolver\'lar bu alanı hiç çözemiyor; DS ve DNSKEY eşleşmesini hemen düzeltin.', fix: '; Kayıt şirketindeki DS kaydını DNS sağlayıcınızın verdiği güncel DS ile değiştirin.' }
        : { id: 'dnssec', group: 'DNS', title: 'DNSSEC', earned: 0, max: 15, status: 'fail', detail: 'Bölge imzalı değil (AD=0); önbellek zehirlemesine karşı koruma yok.', fix: `; DNS sağlayıcınızda DNSSEC'i açın, verilen DS kaydını kayıt şirketine girin:\n${d}.\t3600\tIN\tDS\t<keytag> 13 2 <digest>` },
  );

  // --- CAA
  const issuers = c.caa.filter((x) => /\sissue(wild)?\s/.test(x));
  const onCloudflareDns = c.providers.some((p) => p.category === 'DNS' && p.name === 'Cloudflare DNS');
  const behindCloudflare = c.providers.some((p) => p.name === 'Cloudflare (proxy)');
  const caa = (tag: string, ca: string) => `${d}.\t3600\tIN\tCAA\t0 ${tag} "${ca}"`;
  // Kaynak: developers.cloudflare.com/ssl/edge-certificates/caa-records
  const caaFix = onCloudflareDns
    ? [
        "; Cloudflare DNS, bölgeye ilk CAA eklenince kendi CA'larını (Let's Encrypt, Google Trust Services, SSL.com, Sectigo) otomatik ekler; tek satır yeter.",
        caa('issue', 'letsencrypt.org'),
      ].join('\n')
    : behindCloudflare
      ? [
          "; Cloudflare proxy'sinin sertifika aldığı CA'lar:",
          ...['letsencrypt.org', 'pki.goog; cansignhttpexchanges=yes', 'ssl.com'].flatMap((ca) => [caa('issue', ca), caa('issuewild', ca)]),
        ].join('\n')
      : ["; Sertifikanızı veren CA'yı yazın. Örnek, Let's Encrypt:", caa('issue', 'letsencrypt.org'), caa('issuewild', 'letsencrypt.org')].join('\n');
  R.push(
    issuers.length
      ? { id: 'caa', group: 'DNS', title: 'CAA', earned: 10, max: 10, status: 'pass', detail: `Sertifika verebilecek CA'lar sınırlandırılmış (${issuers.length} kural).` }
      : { id: 'caa', group: 'DNS', title: 'CAA', earned: 0, max: 10, status: 'fail', detail: 'CAA kaydı yok; herhangi bir sertifika otoritesi bu alan için sertifika verebilir.', fix: caaFix },
  );

  // --- SOA serial tutarlılığı (gerçek yayılım sinyali)
  const soa = lr.groups.find((g) => g.key === 'SOA')!;
  const serial = (r: typeof soa.results.cloudflare) => r.answers[0]?.value.split(' ')[2];
  const s1 = serial(soa.results.cloudflare);
  const s2 = serial(soa.results.google);
  R.push(
    s1 && s2
      ? s1 === s2
        ? { id: 'soa', group: 'DNS', title: 'SOA serial', earned: 5, max: 5, status: 'pass', detail: `İki resolver aynı bölge sürümünü görüyor (serial ${s1}).` }
        : { id: 'soa', group: 'DNS', title: 'SOA serial', earned: 2, max: 5, status: 'warn', detail: `Serial farklı (1.1.1.1: ${s1}, 8.8.8.8: ${s2}); son değişiklik henüz her yere yayılmadı.` }
      : { id: 'soa', group: 'DNS', title: 'SOA serial', earned: 0, max: 5, status: 'skip', detail: 'SOA her iki resolver\'dan da alınamadı; tutarlılık ölçülemedi.' },
  );

  // --- MX
  R.push(
    nullMx
      ? { id: 'mx', group: 'E-posta', title: 'MX', earned: 5, max: 5, status: 'pass', detail: 'Null MX (RFC 7505): alan adı bilerek posta kabul etmiyor.' }
      : c.mx.length
        ? { id: 'mx', group: 'E-posta', title: 'MX', earned: 5, max: 5, status: 'pass', detail: `${c.mx.length} MX kaydı var.` }
        : { id: 'mx', group: 'E-posta', title: 'MX', earned: 0, max: 5, status: 'fail', detail: 'MX yok; posta kullanmıyorsanız bunu Null MX ile açıkça bildirin.', fix: `${d}.\t3600\tIN\tMX\t0 .` },
  );

  // --- SPF
  const mechs = suggestedSpfMechanisms(c.providers);
  const spfFix = `${d}.\t3600\tIN\tTXT\t"v=spf1 ${mechs.length ? mechs.join(' ') + ' ' : nullMx || !c.mx.length ? '' : 'mx '}-all"`;
  const spf = c.spf;
  if (!spf.found) {
    R.push({ id: 'spf', group: 'E-posta', title: 'SPF kaydı', earned: 0, max: 10, status: 'fail', detail: 'SPF yok; herkes bu alan adı adına posta gönderebilir.', fix: spfFix });
  } else if (spf.multiple) {
    R.push({ id: 'spf', group: 'E-posta', title: 'SPF kaydı', earned: 3, max: 10, status: 'fail', detail: `${spf.records.length} ayrı v=spf1 kaydı var; RFC 7208 gereği sonuç permerror, SPF hiç çalışmıyor.`, fix: spfFix });
  } else {
    R.push({ id: 'spf', group: 'E-posta', title: 'SPF kaydı', earned: 10, max: 10, status: 'pass', detail: 'Tek ve geçerli bir v=spf1 kaydı var.' });
  }

  const allQ = spf.root?.record?.all ?? null;
  const zoneTxt = (v: string) => `${d}.\t3600\tIN\tTXT\t"${v}"`;
  const redirected = !!spf.root?.record?.redirect;
  if (!spf.found) {
    R.push({ id: 'spf-all', group: 'E-posta', title: 'SPF "all" sonu', earned: 0, max: 10, status: 'fail', detail: 'SPF olmadığı için yetkisiz gönderenler için kural da yok.' });
  } else if (allQ === '-') {
    R.push({ id: 'spf-all', group: 'E-posta', title: 'SPF "all" sonu', earned: 10, max: 10, status: 'pass', detail: '-all: listede olmayan sunucular kesin reddedilir.' });
  } else if (allQ === '~') {
    R.push({ id: 'spf-all', group: 'E-posta', title: 'SPF "all" sonu', earned: 8, max: 10, status: 'warn', detail: '~all (softfail): yetkisiz posta işaretlenir ama reddedilmez; DMARC reject ile birlikte yeterlidir.', fix: zoneTxt(spf.records[0]!.replace(/~all\b/, '-all')) });
  } else if (allQ === '+') {
    R.push({ id: 'spf-all', group: 'E-posta', title: 'SPF "all" sonu', earned: 0, max: 10, status: 'fail', detail: '+all: dünyadaki her sunucuya bu alan adı adına gönderme izni veriyor.', fix: zoneTxt(spf.records[0]!.replace(/\+all\b/, '-all')) });
  } else if (allQ === '?') {
    R.push({ id: 'spf-all', group: 'E-posta', title: 'SPF "all" sonu', earned: 3, max: 10, status: 'warn', detail: '?all (neutral): yetkisiz posta hakkında hiçbir yargı bildirmiyor.', fix: zoneTxt(spf.records[0]!.replace(/\?all\b/, '-all')) });
  } else if (redirected) {
    R.push({ id: 'spf-all', group: 'E-posta', title: 'SPF "all" sonu', earned: 10, max: 10, status: 'pass', detail: `redirect=${spf.root!.record!.redirect}: sonuç hedef kayda devredildi.` });
  } else {
    R.push({ id: 'spf-all', group: 'E-posta', title: 'SPF "all" sonu', earned: 3, max: 10, status: 'warn', detail: '"all" terimi yok; varsayılan sonuç neutral, yani koruma yok.', fix: zoneTxt(`${spf.records[0]} -all`) });
  }

  const L = spf.totalLookups;
  if (!spf.found) {
    R.push({ id: 'spf-lookups', group: 'E-posta', title: 'SPF lookup limiti', earned: 0, max: 5, status: 'skip', detail: 'SPF olmadığı için ölçülmedi.' });
  } else if (L > 10) {
    R.push({ id: 'spf-lookups', group: 'E-posta', title: 'SPF lookup limiti', earned: 0, max: 5, status: 'fail', detail: `${L}/10 DNS lookup: limit aşıldı, alıcılar permerror verip SPF'yi geçersiz sayar; include'ları azaltın veya ip4/ip6 ile düzleştirin.` });
  } else if (L >= 8 || spf.voidLookups > 2) {
    R.push({ id: 'spf-lookups', group: 'E-posta', title: 'SPF lookup limiti', earned: 3, max: 5, status: 'warn', detail: spf.voidLookups > 2 ? `${spf.voidLookups} void lookup var (limit 2); boş include'ları kaldırın.` : `${L}/10 DNS lookup: sınıra yakın, yeni bir gönderici eklemek limiti aşabilir.` });
  } else {
    R.push({ id: 'spf-lookups', group: 'E-posta', title: 'SPF lookup limiti', earned: 5, max: 5, status: 'pass', detail: `${L}/10 DNS lookup kullanılıyor.` });
  }

  // --- DMARC
  const dm = c.dmarc;
  const rua = `mailto:dmarc@${d}`;
  const dmarcFix = (p: string) => `_dmarc.${d}.\t3600\tIN\tTXT\t"v=DMARC1; p=${p}; rua=${rua}; adkim=s; aspf=s"`;
  if (!dm.found) {
    R.push({ id: 'dmarc', group: 'E-posta', title: 'DMARC kaydı', earned: 0, max: 10, status: 'fail', detail: '_dmarc kaydı yok; SPF/DKIM başarısız olan sahte postaya ne olacağını alıcı kendisi belirler.', fix: dmarcFix('none') });
  } else if (dm.multiple || !dm.policy) {
    R.push({ id: 'dmarc', group: 'E-posta', title: 'DMARC kaydı', earned: 3, max: 10, status: 'fail', detail: dm.warnings[0] ?? 'DMARC kaydı geçersiz.', fix: dmarcFix('none') });
  } else {
    R.push({ id: 'dmarc', group: 'E-posta', title: 'DMARC kaydı', earned: 10, max: 10, status: 'pass', detail: 'Geçerli v=DMARC1 kaydı var.' });
  }

  const pol = dm.found && !dm.multiple ? dm.policy : null;
  if (pol === 'reject' && dm.pct >= 100) {
    R.push({ id: 'dmarc-p', group: 'E-posta', title: 'DMARC politikası', earned: 15, max: 15, status: 'pass', detail: 'p=reject: kimlik doğrulamasını geçemeyen sahte posta reddediliyor.' });
  } else if (pol === 'reject' || pol === 'quarantine') {
    const pts = pol === 'quarantine' ? 10 : 12;
    R.push({ id: 'dmarc-p', group: 'E-posta', title: 'DMARC politikası', earned: pts, max: 15, status: 'warn', detail: pol === 'quarantine' ? 'p=quarantine: sahte posta spam klasörüne düşüyor; raporlar temizse reject\'e geçin.' : `p=reject ama pct=${dm.pct}: kalan postalar korumasız.`, fix: dmarcFix('reject') });
  } else if (pol === 'none') {
    R.push({ id: 'dmarc-p', group: 'E-posta', title: 'DMARC politikası', earned: 3, max: 15, status: 'warn', detail: 'p=none: yalnızca izleme modu; sahte posta yine teslim ediliyor.', fix: dmarcFix('quarantine') });
  } else {
    R.push({ id: 'dmarc-p', group: 'E-posta', title: 'DMARC politikası', earned: 0, max: 15, status: 'fail', detail: 'Uygulanan bir DMARC politikası yok.' });
  }

  if (dm.found && dm.rua.length) {
    R.push({ id: 'dmarc-rua', group: 'E-posta', title: 'DMARC raporlama', earned: 5, max: 5, status: 'pass', detail: `Toplu raporlar ${dm.rua.join(', ')} adresine gidiyor.` });
  } else {
    R.push({ id: 'dmarc-rua', group: 'E-posta', title: 'DMARC raporlama', earned: 0, max: 5, status: dm.found ? 'warn' : 'fail', detail: 'rua= yok; kimin sizin adınıza posta gönderdiğini hiç göremezsiniz.', fix: dm.found && dm.raw ? `_dmarc.${d}.\t3600\tIN\tTXT\t"${dm.raw.replace(/;?\s*$/, '')}; rua=${rua}"` : dmarcFix('none') });
  }

  return R;
}
