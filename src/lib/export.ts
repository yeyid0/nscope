import { RESOLVERS, RESOLVER_IDS, rcodeName, TYPE_CODE, type LookupResult, type QueryResult } from './dns';
import type { AuditResult, DkimHit } from './mailAudit';

export type ExportFormat = 'dig' | 'json' | 'md';

const MATCH_LABEL: Record<string, string> = {
  match: 'eşleşiyor', empty: 'kayıt yok', diff: 'FARK', degraded: 'tek taraf', failed: 'başarısız',
};

const pad = (s: string, n: number) => (s.length >= n ? s + ' ' : s + ' '.repeat(n - s.length));

function digBlock(q: QueryResult): string {
  const r = RESOLVERS[q.resolver];
  const head = [
    `; <<>> NSCOPE (DoH) <<>> @${r.ip} ${q.name} ${q.qtype}`,
    q.status !== undefined
      ? `;; ->>HEADER<<- status: ${rcodeName(q.status)}, answers: ${q.answers.length}, flags: qr rd ra${q.ad ? ' ad' : ''}${q.tc ? ' tc' : ''}`
      : `;; HATA: ${q.state} — ${q.error ?? ''}`,
    `;; Query time: ${q.ms} msec`,
    `;; SERVER: ${r.ip} (${r.host}, https)`,
  ];
  const body: string[] = [];
  if (q.status !== undefined) {
    body.push('', ';; QUESTION SECTION:', `;${pad(q.name + '.', 31)}IN\t${q.qtype}`);
    const rows = [...q.chain, ...q.answers];
    if (rows.length) {
      body.push('', ';; ANSWER SECTION:');
      for (const a of rows) body.push(`${pad(a.name + '.', 32)}${a.ttl}\tIN\t${a.type}\t${a.data}`);
    }
    const auth = q.raw?.Authority ?? [];
    if (!rows.length && auth.length) {
      body.push('', ';; AUTHORITY SECTION:');
      for (const a of auth) body.push(`${pad(a.name.replace(/\.$/, '') + '.', 32)}${a.TTL}\tIN\t${Object.keys(TYPE_CODE).find((k) => TYPE_CODE[k] === a.type) ?? a.type}\t${a.data}`);
    }
  }
  return [...head, ...body].join('\n');
}

export function toDig(lr: LookupResult, audit?: AuditResult | null): string {
  const out: string[] = [
    `; NSCOPE raporu — ${lr.domain}`,
    `; ${lr.startedAt} · toplam ${lr.totalMs} ms · DNSSEC: ${lr.dnssec.state}`,
  ];
  if (audit) out.push(`; Altyapı & Mail Sağlık Skoru: ${audit.score}/100`);
  for (const g of lr.groups) {
    out.push('', `;; ======== ${g.key}${g.key === 'DMARC' ? ` (${g.name} TXT)` : ''} · ${MATCH_LABEL[g.match]} ========`);
    for (const r of RESOLVER_IDS) out.push('', digBlock(g.results[r]));
  }
  return out.join('\n') + '\n';
}

export function toJson(lr: LookupResult, audit?: AuditResult | null, dkim?: DkimHit[] | null): string {
  return JSON.stringify(
    {
      tool: 'NSCOPE',
      domain: lr.domain,
      queriedAt: lr.startedAt,
      totalMs: lr.totalMs,
      dnssec: lr.dnssec,
      timing: lr.timing,
      groups: lr.groups.map((g) => ({
        key: g.key,
        name: g.name,
        type: g.qtype,
        match: g.match,
        onlyIn: g.onlyIn,
        resolvers: Object.fromEntries(
          RESOLVER_IDS.map((r) => {
            const q = g.results[r];
            return [r, { url: q.url, ms: q.ms, state: q.state, error: q.error ?? null, raw: q.raw ?? null }];
          }),
        ),
      })),
      audit: audit
        ? {
            score: audit.score,
            rules: audit.rules,
            providers: audit.providers,
            spf: { records: audit.spf.records, totalLookups: audit.spf.totalLookups, voidLookups: audit.spf.voidLookups, includes: audit.spf.includes },
            dmarc: { raw: audit.dmarc.raw, tags: audit.dmarc.tags, warnings: audit.dmarc.warnings },
          }
        : null,
      dkim: dkim ?? null,
    },
    null,
    2,
  );
}

const md = (s: string) => s.replace(/\|/g, '\\|').replace(/\n/g, ' ');

export function toMarkdown(lr: LookupResult, audit?: AuditResult | null, dkim?: DkimHit[] | null): string {
  const L: string[] = [];
  L.push(`## DNS denetimi: \`${lr.domain}\``, '');
  L.push(`Sorgu: ${new Date(lr.startedAt).toLocaleString('tr-TR')} · Cloudflare 1.1.1.1 ve Google 8.8.8.8 DoH · DNSSEC: **${lr.dnssec.state}**`);
  if (audit) L.push('', `**Altyapı & Mail Sağlık Skoru: ${audit.score}/100**`);
  L.push('', '### Kayıtlar', '', '| Tip | Durum | Değer | 1.1.1.1 | 8.8.8.8 |', '|---|---|---|---|---|');
  for (const g of lr.groups) {
    const cf = g.results.cloudflare;
    const gg = g.results.google;
    const vals = [...new Set([...g.shared, ...g.onlyIn.cloudflare, ...g.onlyIn.google])];
    const cell = (q: QueryResult, v?: string) =>
      q.state !== 'noerror' ? q.state.toUpperCase() : v === undefined ? `${q.ms} ms` : q.answers.some((a) => a.value === v) ? '✓' : '—';
    if (!vals.length) {
      L.push(`| ${g.key} | ${MATCH_LABEL[g.match]} | — | ${cell(cf)} | ${cell(gg)} |`);
      continue;
    }
    vals.forEach((v, i) =>
      L.push(`| ${i === 0 ? g.key : ''} | ${i === 0 ? MATCH_LABEL[g.match] : ''} | \`${md(v.length > 120 ? v.slice(0, 117) + '…' : v)}\` | ${cell(cf, v)} | ${cell(gg, v)} |`),
    );
  }
  if (audit) {
    L.push('', '### Denetim', '', '| Kural | Puan | Durum | Açıklama |', '|---|---|---|---|');
    for (const r of audit.rules) L.push(`| ${r.title} | ${r.earned}/${r.max} | ${r.status} | ${md(r.detail)} |`);
    const fixes = audit.rules.filter((r) => r.fix);
    if (fixes.length) {
      L.push('', '### Önerilen kayıtlar', '', '```dns');
      for (const r of fixes) L.push(`; ${r.title}`, r.fix!);
      L.push('```');
    }
    if (audit.providers.length) {
      L.push('', '### Tespit edilen sağlayıcılar', '', '| Kategori | Sağlayıcı | Kanıt |', '|---|---|---|');
      for (const p of audit.providers) L.push(`| ${p.category} | ${p.name} | \`${md(p.evidence)}\` |`);
    }
  }
  if (dkim?.length) {
    L.push('', '### DKIM selector taraması', '', '| Selector | Durum | Anahtar |', '|---|---|---|');
    for (const h of dkim) L.push(`| \`${h.selector}\` | ${h.state} | ${h.keyType ? `${h.keyType}${h.bits ? ` ~${h.bits} bit` : ''}` : '—'} |`);
  }
  return L.join('\n') + '\n';
}
