import { useState } from 'react';
import type { DkimHit, DmarcAnalysis, SpfAnalysis, SpfNode } from '../lib/mailAudit';
import { DKIM_SELECTORS } from '../lib/mailAudit';
import { CopyButton, Section, Spinner } from './ui';

/* ---------------- SPF ---------------- */

function subtotal(n: SpfNode): number {
  return n.ownLookups + n.children.reduce((s, c) => s + subtotal(c), 0);
}

function TreeNode({ node, prefix, last, root }: { node: SpfNode; prefix: string; last: boolean; root?: boolean }) {
  const branch = root ? '' : last ? '└─ ' : '├─ ';
  const nextPrefix = root ? '' : prefix + (last ? '   ' : '│  ');
  const n = subtotal(node);
  return (
    <>
      <div className="flex gap-2 whitespace-pre">
        <span className="text-muted/60">{prefix + branch}</span>
        <span className={node.error ? (node.void ? 'text-warn' : 'text-bad') : 'text-fg'}>
          {root ? node.domain : `${node.via === 'redirect' ? 'redirect=' : 'include:'}${node.domain}`}
        </span>
        {!node.error && <span className="text-muted">+{root ? n : n + 1}</span>}
        {node.error && <span className="text-muted">+1 · {node.error}</span>}
      </div>
      {node.children.map((c, i) => (
        <TreeNode key={`${c.domain}-${i}`} node={c} prefix={nextPrefix} last={i === node.children.length - 1} />
      ))}
    </>
  );
}

export function SpfPanel({ spf, loading }: { spf: SpfAnalysis | null; loading: boolean }) {
  if (!spf) return <Section title="SPF">{loading ? <div className="px-4 py-5"><Spinner text="include zinciri çözülüyor…" /></div> : null}</Section>;
  if (!spf.found)
    return (
      <Section title="SPF">
        <p className="px-4 py-5 text-sm text-muted">Apex TXT kayıtlarında <span className="mono text-fg">v=spf1</span> bulunamadı.</p>
      </Section>
    );
  const L = spf.totalLookups;
  const rec = spf.root?.record;
  const tone = L > 10 ? 'bg-bad' : L >= 8 ? 'bg-warn' : 'bg-ok';
  return (
    <Section
      title="SPF"
      aside={
        <span className={`mono text-[11px] ${L > 10 ? 'text-bad' : L >= 8 ? 'text-warn' : 'text-muted'}`}>
          {L}/10 lookup{spf.voidLookups ? ` · ${spf.voidLookups} void` : ''}
        </span>
      }
    >
      {spf.multiple && (
        <p className="border-b border-line px-4 py-2 text-xs text-bad">{spf.records.length} ayrı v=spf1 kaydı: alıcılar permerror döndürür. Kayıtları tek satırda birleştirin.</p>
      )}
      <div className="flex items-start gap-2 border-b border-line px-4 py-3">
        <code className="mono min-w-0 flex-1 text-xs leading-5 break-all">{spf.records[0]}</code>
        <CopyButton text={spf.records[0]!} />
      </div>
      <div className="border-b border-line px-4 py-3">
        <div className="mb-1.5 flex justify-between">
          <span className="label">RFC 7208 lookup bütçesi</span>
          <span className="mono text-[11px] text-muted">include · a · mx · ptr · exists · redirect</span>
        </div>
        <div className="flex gap-px" role="meter" aria-valuenow={L} aria-valuemin={0} aria-valuemax={10}>
          {Array.from({ length: Math.max(10, L) }, (_, i) => (
            <div key={i} className={`h-3 flex-1 ${i < L ? (i >= 10 ? 'bg-bad' : tone) : 'bg-line'} ${i === 9 ? 'mr-1' : ''}`} />
          ))}
        </div>
      </div>
      {rec && (
        <div className="border-b border-line px-4 py-3">
          <span className="label">Mekanizmalar</span>
          <div className="mt-2 flex flex-wrap gap-1">
            {rec.terms.map((t, i) => (
              <span
                key={i}
                className={`mono border px-1.5 text-[11px] leading-5 ${
                  t.mechanism === 'all'
                    ? t.qualifier === '-' ? 'border-ok text-ok' : t.qualifier === '~' ? 'border-warn text-warn' : 'border-bad text-bad'
                    : t.countsLookup ? 'border-line text-fg' : 'border-line text-muted'
                }`}
                title={t.countsLookup ? 'DNS lookup sayılır' : 'Lookup sayılmaz'}
              >
                {t.raw}
              </span>
            ))}
          </div>
        </div>
      )}
      {spf.root && (
        <div className="mono overflow-x-auto px-4 py-3 text-[11px] leading-5">
          <TreeNode node={spf.root} prefix="" last root />
          {spf.truncated && <p className="mt-1 text-warn">Zincir 30 sorgu sınırında kesildi.</p>}
        </div>
      )}
      {rec && rec.warnings.length > 0 && (
        <ul className="space-y-1 border-t border-line px-4 py-2 text-xs text-warn">
          {rec.warnings.map((w) => (
            <li key={w}>! {w}</li>
          ))}
        </ul>
      )}
    </Section>
  );
}

/* ---------------- DMARC ---------------- */

const DMARC_TAGS: [string, string][] = [
  ['p', 'politika'],
  ['sp', 'alt alan politikası'],
  ['pct', 'uygulama oranı'],
  ['rua', 'toplu rapor'],
  ['ruf', 'adli rapor'],
  ['adkim', 'DKIM hizalama'],
  ['aspf', 'SPF hizalama'],
  ['fo', 'hata raporu seçeneği'],
];

export function DmarcPanel({ dmarc, domain }: { dmarc: DmarcAnalysis | null; domain: string }) {
  if (!dmarc) return null;
  if (!dmarc.found)
    return (
      <Section title="DMARC">
        <p className="px-4 py-4 text-sm text-muted">
          <span className="mono text-fg">_dmarc.{domain}</span> altında <span className="mono text-fg">v=DMARC1</span> yok.
        </p>
        {dmarc.warnings.map((w) => (
          <p key={w} className="border-t border-line px-4 py-2 text-xs text-warn">! {w}</p>
        ))}
      </Section>
    );
  const p = dmarc.policy;
  const pTone = p === 'reject' ? 'text-ok' : p === 'quarantine' ? 'text-warn' : 'text-bad';
  return (
    <Section title="DMARC" aside={<span className={`mono text-[11px] font-semibold ${pTone}`}>p={p ?? '?'}</span>}>
      <div className="flex items-start gap-2 border-b border-line px-4 py-3">
        <code className="mono min-w-0 flex-1 text-xs leading-5 break-all">{dmarc.raw}</code>
        <CopyButton text={dmarc.raw ?? ''} />
      </div>
      <dl className="mono grid grid-cols-[4.5rem_1fr] text-xs">
        {DMARC_TAGS.map(([k, label]) => {
          const v = dmarc.tags[k];
          return (
            <div key={k} className="contents">
              <dt className="border-b border-line px-4 py-1.5 text-muted">{k}</dt>
              <dd className="flex justify-between gap-3 border-b border-line py-1.5 pr-4 break-all">
                <span className={v === undefined ? 'text-muted/50' : k === 'p' ? pTone : 'text-fg'}>{v ?? (k === 'pct' ? '100 (varsayılan)' : k === 'adkim' || k === 'aspf' ? 'r (varsayılan)' : '—')}</span>
                <span className="shrink-0 font-sans text-[11px] text-muted">{label}</span>
              </dd>
            </div>
          );
        })}
      </dl>
      {dmarc.warnings.length > 0 && (
        <ul className="space-y-1 px-4 py-2 text-xs text-warn">
          {dmarc.warnings.map((w) => (
            <li key={w}>! {w}</li>
          ))}
        </ul>
      )}
    </Section>
  );
}

/* ---------------- DKIM ---------------- */

export function DkimPanel({ hits, scanning, onScan }: { hits: DkimHit[] | null; scanning: boolean; onScan: () => void }) {
  const [openSel, setOpenSel] = useState<string | null>(null);
  const found = hits?.filter((h) => h.state === 'found').length ?? 0;
  return (
    <Section
      title="DKIM"
      aside={hits ? <span className={`mono text-[11px] ${found ? 'text-ok' : 'text-muted'}`}>{found}/{hits.length} selector</span> : undefined}
    >
      {!hits ? (
        <div className="px-4 py-4">
          <p className="mb-3 text-xs leading-5 text-muted">
            DKIM anahtarının adı (selector) DNS'ten listelenemez; yalnızca tahmin edilerek sorulabilir. Yaygın {DKIM_SELECTORS.length} selector için{' '}
            <span className="mono text-fg">{'{selector}'}._domainkey</span> TXT kaydına bakılır.
          </p>
          <button
            onClick={onScan}
            disabled={scanning}
            className="mono w-full border border-line px-3 py-2 text-left text-xs hover:border-fg disabled:cursor-wait"
          >
            {scanning ? <Spinner text={`${DKIM_SELECTORS.length} selector sorgulanıyor…`} /> : `→ Yaygın DKIM selector tara (${DKIM_SELECTORS.join(', ')})`}
          </button>
        </div>
      ) : (
        <>
          <ul className="mono text-xs">
            {hits.map((h) => (
              <li key={h.selector} className="border-b border-line last:border-b-0">
                <button
                  className="flex w-full items-center gap-3 px-4 py-1.5 text-left hover:bg-bg disabled:cursor-default"
                  disabled={!h.raw}
                  onClick={() => setOpenSel((s) => (s === h.selector ? null : h.selector))}
                  aria-expanded={openSel === h.selector}
                >
                  <span
                    className={`w-3 font-bold ${h.state === 'found' ? (h.note ? 'text-warn' : 'text-ok') : h.state === 'revoked' ? 'text-warn' : h.state === 'error' ? 'text-bad' : 'text-muted/50'}`}
                  >
                    {h.state === 'found' ? '✓' : h.state === 'revoked' ? '∅' : h.state === 'error' ? '!' : '·'}
                  </span>
                  <span className={h.state === 'none' ? 'text-muted' : 'text-fg'}>{h.selector}</span>
                  <span className="ml-auto text-muted">
                    {h.state === 'found' ? `${h.keyType} ~${h.bits ?? '?'} bit` : h.state === 'revoked' ? 'iptal' : h.state === 'error' ? h.note : 'yok'}
                  </span>
                  <span className="w-12 text-right text-muted/70">{h.ms}ms</span>
                </button>
                {openSel === h.selector && h.raw && (
                  <div className="flex items-start gap-2 border-t border-line bg-bg px-4 py-2">
                    <code className="min-w-0 flex-1 text-[11px] leading-4 break-all text-muted">{h.name}: {h.raw}</code>
                    <CopyButton text={h.raw} />
                  </div>
                )}
                {h.note && h.state !== 'error' && <p className="px-4 pb-1.5 pl-10 font-sans text-[11px] text-warn">{h.note}</p>}
              </li>
            ))}
          </ul>
          {found === 0 && (
            <p className="border-t border-line px-4 py-2 text-[11px] leading-4 text-muted">
              Hiçbiri bulunamadı. Bu DKIM'in olmadığı anlamına gelmez; sağlayıcınız farklı bir selector kullanıyor olabilir. Gelen bir e-postanın <span className="mono">DKIM-Signature: s=</span> başlığına bakın.
            </p>
          )}
        </>
      )}
    </Section>
  );
}
