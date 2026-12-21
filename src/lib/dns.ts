/**
 * DNS-over-HTTPS (JSON) istemcisi.
 * Cloudflare (1.1.1.1) ve Google (8.8.8.8) uç noktalarına tarayıcıdan doğrudan gider.
 * Hiçbir fonksiyon throw etmez: her sorgu bir QueryResult olarak döner.
 */

export type ResolverId = 'cloudflare' | 'google';

export const RESOLVERS: Record<ResolverId, { id: ResolverId; label: string; ip: string; host: string }> = {
  cloudflare: { id: 'cloudflare', label: 'Cloudflare', ip: '1.1.1.1', host: 'cloudflare-dns.com' },
  google: { id: 'google', label: 'Google', ip: '8.8.8.8', host: 'dns.google' },
};

export const RESOLVER_IDS: ResolverId[] = ['cloudflare', 'google'];

export const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'CAA', 'SOA'] as const;
export type RecordType = (typeof RECORD_TYPES)[number];

/** Sorgu grubu: 8 kayıt tipi + DMARC (_dmarc.{domain} TXT). */
export type GroupKey = RecordType | 'DMARC';
export const GROUP_KEYS: GroupKey[] = [...RECORD_TYPES, 'DMARC'];

export const TYPE_CODE: Record<string, number> = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, DS: 43, RRSIG: 46, DNSKEY: 48, CAA: 257,
};
const CODE_TYPE: Record<number, string> = Object.fromEntries(Object.entries(TYPE_CODE).map(([k, v]) => [v, k]));
export const typeName = (code: number): string => CODE_TYPE[code] ?? `TYPE${code}`;

export const RCODE: Record<number, string> = {
  0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED',
};
export const rcodeName = (s: number): string => RCODE[s] ?? `RCODE${s}`;

export interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

export interface DohJson {
  Status: number;
  TC?: boolean;
  RD?: boolean;
  RA?: boolean;
  AD?: boolean;
  CD?: boolean;
  Question?: { name: string; type: number }[];
  Answer?: DohAnswer[];
  Authority?: DohAnswer[];
  Comment?: string | string[];
}

export interface DnsRecord {
  name: string;
  type: string;
  ttl: number;
  /** Resolver'ın döndürdüğü ham veri. */
  data: string;
  /** Karşılaştırma ve analiz için normalize edilmiş değer. */
  value: string;
}

/**
 * noerror  → Status 0 (cevap boş olabilir: NODATA)
 * nxdomain → Status 3
 * servfail → Status 2
 * dnserror → diğer RCODE'lar (REFUSED, FORMERR…)
 * timeout / network / http / parse → taşıma katmanı hataları
 * aborted  → kullanıcı yeni sorgu başlattı
 */
export type QueryState =
  | 'noerror' | 'nxdomain' | 'servfail' | 'dnserror'
  | 'timeout' | 'network' | 'http' | 'parse' | 'aborted';

export interface QueryResult {
  resolver: ResolverId;
  name: string;
  qtype: string;
  url: string;
  ms: number;
  state: QueryState;
  status?: number;
  ad?: boolean;
  tc?: boolean;
  /** Sadece istenen tipteki kayıtlar. */
  answers: DnsRecord[];
  /** Yanıttaki CNAME zinciri (istenen tip CNAME değilse). */
  chain: DnsRecord[];
  raw?: DohJson;
  error?: string;
}

export const isTransportFailure = (s: QueryState) =>
  s === 'timeout' || s === 'network' || s === 'http' || s === 'parse' || s === 'aborted';

export const DEFAULT_TIMEOUT_MS = 7000;

export function buildUrl(resolver: ResolverId, name: string, type: string, opts: { cd?: boolean } = {}): string {
  const q = new URLSearchParams({ name, type });
  if (opts.cd) q.set('cd', '1');
  return resolver === 'cloudflare'
    ? `https://cloudflare-dns.com/dns-query?${q}`
    : `https://dns.google/resolve?${q}`;
}

export interface QueryOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
  /** DNSSEC doğrulamasını kapat (bogus tespiti için). */
  cd?: boolean;
}

export async function queryDoh(
  resolver: ResolverId,
  name: string,
  type: string,
  opts: QueryOptions = {},
): Promise<QueryResult> {
  const url = buildUrl(resolver, name, type, { cd: opts.cd });
  const base: QueryResult = { resolver, name, qtype: type, url, ms: 0, state: 'network', answers: [], chain: [] };
  const ctrl = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    ctrl.abort();
  }, opts.timeoutMs ?? DEFAULT_TIMEOUT_MS);
  const onOuterAbort = () => ctrl.abort();
  if (opts.signal) {
    if (opts.signal.aborted) ctrl.abort();
    else opts.signal.addEventListener('abort', onOuterAbort, { once: true });
  }

  const t0 = performance.now();
  try {
    const res = await fetch(url, {
      method: 'GET',
      // Cloudflare JSON formatı için gerekli; Accept CORS-safelisted olduğundan preflight tetiklemez.
      headers: resolver === 'cloudflare' ? { Accept: 'application/dns-json' } : undefined,
      signal: ctrl.signal,
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
    });
    const text = await res.text();
    base.ms = Math.round(performance.now() - t0);
    let json: DohJson | undefined;
    try {
      json = JSON.parse(text) as DohJson;
    } catch {
      json = undefined;
    }
    if (!res.ok && (!json || typeof json.Status !== 'number')) {
      return { ...base, state: 'http', error: `HTTP ${res.status} ${res.statusText}`.trim() };
    }
    if (!json || typeof json.Status !== 'number') {
      return { ...base, state: 'parse', error: 'Yanıt DNS JSON formatında değil.' };
    }
    return interpret(base, json, type);
  } catch (err) {
    base.ms = Math.round(performance.now() - t0);
    if (timedOut) {
      return { ...base, state: 'timeout', error: `${opts.timeoutMs ?? DEFAULT_TIMEOUT_MS} ms içinde yanıt gelmedi.` };
    }
    if (opts.signal?.aborted) return { ...base, state: 'aborted', error: 'İptal edildi.' };
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ...base,
      state: 'network',
      error: `Bağlantı kurulamadı (${msg}). Çevrimdışı olabilirsiniz ya da bir eklenti/kurumsal filtre DoH'yi engelliyor.`,
    };
  } finally {
    clearTimeout(timer);
    opts.signal?.removeEventListener('abort', onOuterAbort);
  }
}

function interpret(base: QueryResult, json: DohJson, type: string): QueryResult {
  const want = TYPE_CODE[type];
  const all = (json.Answer ?? []).map(toRecord);
  const answers = all.filter((r) => TYPE_CODE[r.type] === want);
  const chain = type === 'CNAME' ? [] : all.filter((r) => r.type === 'CNAME');
  const status = json.Status;
  const state: QueryState =
    status === 0 ? 'noerror' : status === 3 ? 'nxdomain' : status === 2 ? 'servfail' : 'dnserror';
  const out: QueryResult = { ...base, raw: json, status, ad: json.AD === true, tc: json.TC === true, answers, chain, state };
  if (state !== 'noerror') out.error = describeRcode(status, json);
  return out;
}

function describeRcode(status: number, json: DohJson): string {
  const extra = Array.isArray(json.Comment) ? json.Comment.join(' ') : json.Comment ?? '';
  switch (status) {
    case 3: return 'NXDOMAIN: bu isim DNS\'te yok.';
    case 2: return `SERVFAIL: resolver yetkili sunucudan geçerli yanıt alamadı${extra ? ` (${extra})` : ''}.`;
    case 5: return 'REFUSED: sunucu sorguyu reddetti.';
    default: return `${rcodeName(status)}${extra ? `: ${extra}` : ''}`;
  }
}

function toRecord(a: DohAnswer): DnsRecord {
  const type = typeName(a.type);
  return { name: stripDot(a.name), type, ttl: a.TTL, data: a.data, value: normalizeData(type, a.data) };
}

/* ---------------- Normalizasyon ---------------- */

export const stripDot = (s: string) => s.replace(/\.$/, '');
const host = (s: string) => stripDot(s.trim().toLowerCase());

export function normalizeData(type: string, data: string): string {
  const d = data.trim();
  switch (type) {
    case 'A':
      return d;
    case 'AAAA':
      return canonicalIPv6(d);
    case 'CNAME':
    case 'NS':
    case 'PTR':
      return host(d);
    case 'MX': {
      const [pref, ex] = d.split(/\s+/);
      return `${Number(pref)} ${host(ex ?? '')}`;
    }
    case 'TXT':
      return unquoteTxt(d);
    case 'CAA':
      return normalizeCaa(d);
    case 'SOA': {
      const p = d.split(/\s+/);
      return [host(p[0] ?? ''), host(p[1] ?? ''), ...p.slice(2)].join(' ');
    }
    default:
      return d;
  }
}

/** `"part1" "part2"` → `part1part2`. Tırnaksız veri olduğu gibi döner (Google böyle verir). */
export function unquoteTxt(data: string): string {
  if (!data.startsWith('"')) return data;
  const parts: string[] = [];
  let i = 0;
  while (i < data.length) {
    if (data[i] !== '"') {
      i++;
      continue;
    }
    i++;
    let cur = '';
    while (i < data.length && data[i] !== '"') {
      if (data[i] === '\\' && i + 1 < data.length) {
        const dec = data.slice(i + 1, i + 4);
        if (/^\d{3}$/.test(dec)) {
          cur += String.fromCharCode(Number(dec));
          i += 4;
        } else {
          cur += data[i + 1];
          i += 2;
        }
      } else {
        cur += data[i];
        i++;
      }
    }
    parts.push(cur);
    i++;
  }
  return parts.join('');
}

function normalizeCaa(d: string): string {
  // RFC 3597 genel format: \# 19 00 05 69 73 73 75 65 ...
  if (d.startsWith('\\#')) {
    const hex = d.replace(/^\\#\s*\d+\s*/, '').replace(/\s+/g, '');
    const bytes = hex.match(/../g)?.map((h) => parseInt(h, 16)) ?? [];
    if (bytes.length >= 2) {
      const flags = bytes[0]!;
      const tagLen = bytes[1]!;
      const tag = String.fromCharCode(...bytes.slice(2, 2 + tagLen));
      const value = String.fromCharCode(...bytes.slice(2 + tagLen));
      return `${flags} ${tag.toLowerCase()} "${value}"`;
    }
    return d;
  }
  const m = d.match(/^(\d+)\s+(\S+)\s+(.*)$/);
  if (!m) return d;
  const value = m[3]!.startsWith('"') ? unquoteTxt(m[3]!) : m[3]!;
  return `${Number(m[1])} ${m[2]!.toLowerCase()} "${value}"`;
}

export function expandIPv6(ip: string): string {
  const s = ip.toLowerCase();
  if (!s.includes(':')) return s;
  const [head, tail] = s.split('::') as [string, string | undefined];
  const h = head ? head.split(':') : [];
  const t = tail !== undefined && tail !== '' ? tail.split(':') : [];
  const missing = tail !== undefined ? 8 - h.length - t.length : 0;
  const full = [...h, ...Array(Math.max(0, missing)).fill('0'), ...t];
  return full.map((g) => g.padStart(4, '0')).join(':');
}

/** RFC 5952 kanonik kısa biçim: resolver'lar farklı yazsa da aynı değer aynı dizgeye düşer. */
export function canonicalIPv6(ip: string): string {
  const full = expandIPv6(ip);
  if (!full.includes(':') || full.includes('.')) return full;
  const groups = full.split(':').map((g) => g.replace(/^0+(?=.)/, ''));
  let best = { start: -1, len: 0 };
  for (let i = 0; i < groups.length; ) {
    if (groups[i] !== '0') { i++; continue; }
    let j = i;
    while (j < groups.length && groups[j] === '0') j++;
    if (j - i > best.len) best = { start: i, len: j - i };
    i = j;
  }
  if (best.len < 2) return groups.join(':');
  const head = groups.slice(0, best.start).join(':');
  const tail = groups.slice(best.start + best.len).join(':');
  return `${head}::${tail}`;
}

/* ---------------- Çift resolver karşılaştırma ---------------- */

/**
 * match    → iki taraf aynı (boş olmayan) kümeyi döndürdü
 * empty    → iki taraf da kayıt yok dedi (NODATA ya da ikisi de NXDOMAIN)
 * diff     → iki taraf da yanıt verdi ama küme / RCODE farklı
 * degraded → taraflardan biri taşıma hatası verdi, diğeri yanıtladı
 * failed   → iki taraf da başarısız (taşıma hatası veya SERVFAIL)
 */
export type MatchState = 'match' | 'empty' | 'diff' | 'degraded' | 'failed';

export interface GroupResult {
  key: GroupKey;
  name: string;
  qtype: RecordType;
  results: Record<ResolverId, QueryResult>;
  match: MatchState;
  shared: string[];
  onlyIn: Record<ResolverId, string[]>;
}

export function compareGroup(key: GroupKey, name: string, qtype: RecordType, cf: QueryResult, g: QueryResult): GroupResult {
  const setOf = (r: QueryResult) => new Set(r.answers.map((a) => a.value));
  const a = setOf(cf);
  const b = setOf(g);
  // Doğal sıralama: MX önceliği "5" < "10" olarak sıralanır.
  const natural = (x: string, y: string) => x.localeCompare(y, 'en', { numeric: true, sensitivity: 'base' });
  const shared = [...a].filter((v) => b.has(v)).sort(natural);
  const onlyIn = {
    cloudflare: [...a].filter((v) => !b.has(v)).sort(natural),
    google: [...b].filter((v) => !a.has(v)).sort(natural),
  };
  const tf = isTransportFailure(cf.state);
  const tg = isTransportFailure(g.state);
  const failLike = (s: QueryState) => isTransportFailure(s) || s === 'servfail' || s === 'dnserror';

  let match: MatchState;
  if (failLike(cf.state) && failLike(g.state)) match = 'failed';
  else if (tf || tg) match = 'degraded';
  else if (cf.state !== g.state) match = 'diff';
  else if (onlyIn.cloudflare.length || onlyIn.google.length) match = 'diff';
  else if (a.size === 0) match = 'empty';
  else match = 'match';

  return { key, name, qtype, results: { cloudflare: cf, google: g }, match, shared, onlyIn };
}

/* ---------------- Tam tarama ---------------- */

export type DnssecState = 'validated' | 'unsigned' | 'bogus' | 'unknown';

export interface DnssecInfo {
  state: DnssecState;
  perResolver: Record<ResolverId, boolean | null>;
  note: string;
}

export interface LookupResult {
  domain: string;
  startedAt: string;
  totalMs: number;
  groups: GroupResult[];
  dnssec: DnssecInfo;
  /** İki resolver da alan adını NXDOMAIN olarak bildirdi. */
  nxdomain: boolean;
  timing: Record<ResolverId, { median: number; max: number; count: number; failures: number }>;
}

export const groupName = (domain: string, key: GroupKey) => (key === 'DMARC' ? `_dmarc.${domain}` : domain);
export const groupType = (key: GroupKey): RecordType => (key === 'DMARC' ? 'TXT' : key);

export type ProgressFn = (key: GroupKey, result: QueryResult) => void;

export async function runLookup(domain: string, signal?: AbortSignal, onProgress?: ProgressFn): Promise<LookupResult> {
  const t0 = performance.now();
  const startedAt = new Date().toISOString();
  const jobs = GROUP_KEYS.flatMap((key) =>
    RESOLVER_IDS.map((resolver) => ({
      key,
      resolver,
      p: queryDoh(resolver, groupName(domain, key), groupType(key), { signal }).then((r) => {
        onProgress?.(key, r);
        return r;
      }),
    })),
  );
  const settled = await Promise.allSettled(jobs.map((j) => j.p));

  const byKey = new Map<GroupKey, Partial<Record<ResolverId, QueryResult>>>();
  settled.forEach((s, i) => {
    const job = jobs[i]!;
    const res: QueryResult =
      s.status === 'fulfilled'
        ? s.value
        : {
            resolver: job.resolver, name: groupName(domain, job.key), qtype: groupType(job.key),
            url: buildUrl(job.resolver, groupName(domain, job.key), groupType(job.key)),
            ms: 0, state: 'network', answers: [], chain: [], error: String(s.reason),
          };
    const slot = byKey.get(job.key) ?? {};
    slot[job.resolver] = res;
    byKey.set(job.key, slot);
  });

  const groups = GROUP_KEYS.map((key) => {
    const slot = byKey.get(key)!;
    return compareGroup(key, groupName(domain, key), groupType(key), slot.cloudflare!, slot.google!);
  });

  const apex = groups.filter((g) => g.key !== 'DMARC');
  const nxdomain = apex.every((g) => g.results.cloudflare.state === 'nxdomain' && g.results.google.state === 'nxdomain');
  const dnssec = await assessDnssec(domain, groups, signal);

  const timing = Object.fromEntries(
    RESOLVER_IDS.map((r) => {
      const rs = groups.map((g) => g.results[r]);
      const ok = rs.filter((x) => !isTransportFailure(x.state)).map((x) => x.ms).sort((a, b) => a - b);
      const median = ok.length ? ok[Math.floor((ok.length - 1) / 2)]! : 0;
      return [r, { median, max: ok.length ? ok[ok.length - 1]! : 0, count: rs.length, failures: rs.length - ok.length }];
    }),
  ) as LookupResult['timing'];

  return { domain, startedAt, totalMs: Math.round(performance.now() - t0), groups, dnssec, nxdomain, timing };
}

/**
 * AD bayrağı: resolver DNSSEC zincirini doğruladıysa 1.
 * SOA (yoksa NS, A) yanıtı referans alınır. SERVFAIL gelirse cd=1 ile tekrar sorulur:
 * doğrulama kapalıyken yanıt geliyorsa imza bozuk (bogus) demektir.
 */
async function assessDnssec(domain: string, groups: GroupResult[], signal?: AbortSignal): Promise<DnssecInfo> {
  const ref = (['SOA', 'NS', 'A'] as GroupKey[]).map((k) => groups.find((g) => g.key === k)!);
  const perResolver = Object.fromEntries(
    RESOLVER_IDS.map((r) => {
      const hit = ref.find((g) => g.results[r].state === 'noerror' && g.results[r].answers.length > 0);
      return [r, hit ? hit.results[r].ad === true : null];
    }),
  ) as Record<ResolverId, boolean | null>;

  const soa = ref[0]!;
  const servfailed = RESOLVER_IDS.filter((r) => soa.results[r].state === 'servfail');
  if (servfailed.length) {
    const retry = await queryDoh(servfailed[0]!, domain, 'SOA', { cd: true, signal });
    if (retry.state === 'noerror') {
      return {
        state: 'bogus',
        perResolver,
        note: `${RESOLVERS[servfailed[0]!].ip} doğrulama açıkken SERVFAIL, cd=1 ile NOERROR döndü: DNSSEC imza zinciri bozuk.`,
      };
    }
  }

  const vals = RESOLVER_IDS.map((r) => perResolver[r]).filter((v): v is boolean => v !== null);
  if (!vals.length) return { state: 'unknown', perResolver, note: 'Referans kayıt (SOA/NS/A) alınamadığı için AD bayrağı okunamadı.' };
  if (vals.every(Boolean)) return { state: 'validated', perResolver, note: 'Yanıtlar AD=1 ile geldi: imza zinciri kökten bu bölgeye kadar doğrulandı.' };
  if (vals.some(Boolean)) return { state: 'validated', perResolver, note: 'Resolver\'lardan yalnızca biri AD=1 döndürdü; DS kaydı yeni eklenmiş olabilir.' };
  return { state: 'unsigned', perResolver, note: 'AD=0: bölge imzalı değil ya da üst bölgede DS kaydı yok.' };
}

/* ---------------- Yardımcı TXT çözümleyici (SPF/DKIM için) ---------------- */

export interface TxtLookup {
  name: string;
  state: QueryState;
  values: string[];
  resolver: ResolverId;
  ms: number;
}

/** Cloudflare'i dener, taşıma hatası veya SERVFAIL olursa Google'a düşer. */
export async function resolveTxt(name: string, signal?: AbortSignal): Promise<TxtLookup> {
  let r = await queryDoh('cloudflare', name, 'TXT', { signal, timeoutMs: 5000 });
  if (isTransportFailure(r.state) || r.state === 'servfail') {
    const g = await queryDoh('google', name, 'TXT', { signal, timeoutMs: 5000 });
    if (!isTransportFailure(g.state)) r = g;
  }
  return { name, state: r.state, values: r.answers.map((a) => a.value), resolver: r.resolver, ms: r.ms };
}
