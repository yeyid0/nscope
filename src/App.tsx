import { useCallback, useEffect, useRef, useState } from 'react';
import { CommandBar } from './components/CommandBar';
import { ExportPanel } from './components/ExportPanel';
import { Landing } from './components/Landing';
import { DkimPanel, DmarcPanel, SpfPanel } from './components/MailPanels';
import { Providers } from './components/Providers';
import { QueryMatrix, type PartialMap } from './components/QueryMatrix';
import { RecordGroup } from './components/RecordGroup';
import { ScoreLedger } from './components/ScoreLedger';
import { CopyButton, Section } from './components/ui';
import { GROUP_KEYS, RESOLVERS, RESOLVER_IDS, isTransportFailure, runLookup, type GroupKey, type LookupResult } from './lib/dns';
import { clearHistory, loadHistory, pushHistory, removeHistory, type HistoryEntry } from './lib/history';
import { cleanDomainInput } from './lib/input';
import { runAudit, scanDkim, type AuditResult, type DkimHit } from './lib/mailAudit';

type Phase = 'idle' | 'running' | 'done';

function setUrl(domain: string | null) {
  const url = new URL(window.location.href);
  if (domain) url.searchParams.set('domain', domain);
  else url.searchParams.delete('domain');
  window.history.replaceState(null, '', url);
  document.title = domain ? `${domain} — NSCOPE` : 'NSCOPE — DNS, yayılım ve e-posta denetimi';
}

const shareUrl = (d: string) => `${window.location.origin}${window.location.pathname}?domain=${encodeURIComponent(d)}`;

export default function App() {
  const [phase, setPhase] = useState<Phase>('idle');
  const [domain, setDomain] = useState('');
  const [partial, setPartial] = useState<PartialMap>({});
  const [lookup, setLookup] = useState<LookupResult | null>(null);
  const [audit, setAudit] = useState<AuditResult | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [dkim, setDkim] = useState<DkimHit[] | null>(null);
  const [dkimScanning, setDkimScanning] = useState(false);
  const [history, setHistory] = useState<HistoryEntry[]>(() => loadHistory());
  const abortRef = useRef<AbortController | null>(null);

  const run = useCallback(async (d: string) => {
    abortRef.current?.abort();
    const ac = new AbortController();
    abortRef.current = ac;
    setDomain(d);
    setPartial({});
    setLookup(null);
    setAudit(null);
    setDkim(null);
    setDkimScanning(false);
    setAuditLoading(false);
    setPhase('running');
    setUrl(d);

    const lr = await runLookup(d, ac.signal, (key, r) => {
      if (ac.signal.aborted) return;
      setPartial((p) => ({ ...p, [key]: { ...p[key], [r.resolver]: r } }));
    });
    if (ac.signal.aborted) return;
    setLookup(lr);
    setPhase('done');
    const at = new Date().toISOString();
    const unreachable = lr.groups.every((g) => RESOLVER_IDS.every((r) => isTransportFailure(g.results[r].state)));
    if (unreachable) return;
    setHistory(pushHistory({ domain: d, at }));
    if (lr.nxdomain) return;

    setAuditLoading(true);
    try {
      const a = await runAudit(lr, ac.signal);
      if (ac.signal.aborted) return;
      setAudit(a);
      setHistory(pushHistory({ domain: d, at, score: a.score }));
    } catch {
      /* runAudit ağ hatalarını kendi içinde durum olarak döndürür; buraya yalnızca beklenmeyen hata düşer */
    } finally {
      if (!ac.signal.aborted) setAuditLoading(false);
    }
  }, []);

  const runDkim = useCallback(async () => {
    if (!lookup) return;
    const signal = abortRef.current?.signal;
    setDkimScanning(true);
    const hits = await scanDkim(lookup.domain, signal);
    if (signal?.aborted) return;
    setDkim(hits);
    setDkimScanning(false);
  }, [lookup]);

  // ?domain= parametresi: paylaşılan bağlantı doğrudan taranır
  useEffect(() => {
    const q = new URLSearchParams(window.location.search).get('domain');
    if (q) {
      const c = cleanDomainInput(q);
      if (c.ok) void run(c.domain);
    }
    return () => abortRef.current?.abort();
  }, [run]);

  const reset = () => {
    abortRef.current?.abort();
    setPhase('idle');
    setDomain('');
    setLookup(null);
    setAudit(null);
    setDkim(null);
    setUrl(null);
  };

  const jump = (k: GroupKey) => document.getElementById(`g-${k}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' });

  const matches = lookup ? (Object.fromEntries(lookup.groups.map((g) => [g.key, g.match])) as Record<GroupKey, (typeof lookup.groups)[number]['match']>) : undefined;
  const unreachable = lookup?.groups.every((g) => RESOLVER_IDS.every((r) => isTransportFailure(g.results[r].state)));
  const doneCount = GROUP_KEYS.reduce((n, k) => n + RESOLVER_IDS.filter((r) => partial[k]?.[r]).length, 0);

  return (
    <div className="min-h-screen">
      <header className="border-b border-line">
        <div className="mx-auto flex h-12 max-w-[1280px] items-center gap-4 px-4 md:px-8">
          <button onClick={reset} className="mono text-sm font-bold tracking-[0.2em]" aria-label="NSCOPE ana ekran">
            NSCOPE
          </button>
          <span className="mono hidden text-[11px] text-muted sm:inline">DoH · 1.1.1.1 ⇄ 8.8.8.8 · A AAAA CNAME MX NS TXT CAA SOA _dmarc</span>
          <span className="mono ml-auto text-[11px] text-muted">
            <kbd className="border border-line px-1">/</kbd> ara
          </span>
        </div>
      </header>

      <main className="mx-auto max-w-[1280px] space-y-6 px-4 py-6 md:px-8 md:py-8">
        <CommandBar initial={domain} busy={phase === 'running'} onSubmit={run} />

        {phase === 'idle' && (
          <Landing
            history={history}
            onPick={run}
            onRemove={(d) => setHistory(removeHistory(d))}
            onClear={() => setHistory(clearHistory())}
          />
        )}

        {phase === 'running' && (
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="mono text-sm">{domain}</span>
              <span className="mono text-[11px] text-muted tabular-nums">{doneCount}/{GROUP_KEYS.length * RESOLVER_IDS.length} yanıt</span>
            </div>
            <QueryMatrix cells={partial} />
          </div>
        )}

        {phase === 'done' && lookup && (
          <>
            <Summary lookup={lookup} audit={audit} onRerun={() => run(lookup.domain)} />

            {unreachable ? (
              <div className="border border-bad bg-surface px-4 py-4">
                <p className="mono text-sm text-bad">Hiçbir resolver'a ulaşılamadı.</p>
                <p className="mt-1 text-xs leading-5 text-muted">
                  18 isteğin tamamı taşıma katmanında başarısız oldu ({lookup.groups[0]!.results.cloudflare.state}). İnternet bağlantınızı, reklam/izleyici engelleyicileri veya
                  cloudflare-dns.com ve dns.google'ı engelleyen bir kurumsal filtreyi kontrol edin.
                </p>
                <p className="mono mt-2 text-[11px] text-muted">{lookup.groups[0]!.results.cloudflare.error}</p>
              </div>
            ) : (
              <>
                <QueryMatrix cells={Object.fromEntries(lookup.groups.map((g) => [g.key, g.results]))} matches={matches} onJump={jump} />

                {lookup.nxdomain && (
                  <div className="border border-bad bg-surface px-4 py-4">
                    <p className="mono text-sm">
                      <span className="font-bold text-bad">NXDOMAIN</span> · {lookup.domain}
                    </p>
                    <p className="mt-1 text-xs leading-5 text-muted">
                      İki resolver da bu alan adının DNS'te var olmadığını bildirdi (RCODE 3). Yazım hatası olabilir, alan adı hiç kaydedilmemiş ya da süresi dolup
                      bölgeden kaldırılmış olabilir. Denetim çalıştırılmadı.
                    </p>
                  </div>
                )}

                {!lookup.nxdomain && (
                  <div className="grid items-start gap-6 lg:grid-cols-12">
                    <Section
                      title="Kayıtlar · resolver karşılaştırması"
                      className="lg:col-span-7"
                      aside={
                        <span className="mono text-[11px] text-muted">
                          {lookup.groups.filter((g) => g.match === 'diff').length} DIFF · {lookup.groups.filter((g) => g.match === 'failed' || g.match === 'degraded').length} hata
                        </span>
                      }
                    >
                      {lookup.groups.map((g) => (
                        <RecordGroup key={g.key} group={g} />
                      ))}
                    </Section>
                    <div className="lg:col-span-5">
                      <ScoreLedger audit={audit} loading={auditLoading} />
                    </div>
                  </div>
                )}

                {!lookup.nxdomain && (
                  <div className="grid items-start gap-6 lg:grid-cols-12">
                    <div className="lg:col-span-7">
                      <SpfPanel spf={audit?.spf ?? null} loading={auditLoading} />
                    </div>
                    <div className="space-y-6 lg:col-span-5">
                      <DmarcPanel dmarc={audit?.dmarc ?? null} domain={lookup.domain} />
                      <DkimPanel hits={dkim} scanning={dkimScanning} onScan={runDkim} />
                    </div>
                  </div>
                )}

                {audit && <Providers hits={audit.providers} />}
              </>
            )}

            <ExportPanel lookup={lookup} audit={audit} dkim={dkim} />
          </>
        )}
      </main>

      <footer className="mx-auto max-w-[1280px] px-4 pb-8 md:px-8">
        <p className="mono border-t border-line pt-4 text-[11px] leading-5 text-muted">
          NSCOPE sunucusuz çalışır: sorgular bu tarayıcıdan doğrudan {RESOLVERS.cloudflare.host} ve {RESOLVERS.google.host} adreslerine gider. Geçmiş yalnızca bu cihazın
          localStorage'ında tutulur.
        </p>
      </footer>
    </div>
  );
}

function Summary({ lookup, audit, onRerun }: { lookup: LookupResult; audit: AuditResult | null; onRerun: () => void }) {
  const ds = lookup.dnssec;
  const dsMeta =
    ds.state === 'validated'
      ? { t: 'DOĞRULANDI', c: 'text-ok' }
      : ds.state === 'bogus'
        ? { t: 'BOZUK', c: 'text-bad' }
        : ds.state === 'unsigned'
          ? { t: 'İMZASIZ', c: 'text-warn' }
          : { t: 'BİLİNMİYOR', c: 'text-muted' };
  const diffs = lookup.groups.filter((g) => g.match === 'diff').length;
  const fails = lookup.groups.filter((g) => g.match === 'failed' || g.match === 'degraded').length;
  const when = new Date(lookup.startedAt);

  return (
    <div className="grid grid-cols-2 gap-px border border-line bg-line md:grid-cols-6">
      <div className="col-span-2 bg-surface px-4 py-3">
        <div className="label">alan adı</div>
        <div className="mono mt-1 truncate text-xl font-semibold md:text-2xl" title={lookup.domain}>
          {lookup.domain}
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <span className="mono text-[11px] text-muted tabular-nums">
            {when.toLocaleTimeString('tr-TR')} · {lookup.totalMs} ms
          </span>
          <CopyButton text={shareUrl(lookup.domain)} label="bağlantı" />
          <button onClick={onRerun} className="mono border border-line px-1.5 py-0.5 text-[11px] leading-4 text-muted hover:border-muted hover:text-fg">
            yeniden tara
          </button>
        </div>
      </div>
      {RESOLVER_IDS.map((r) => {
        const t = lookup.timing[r];
        return (
          <div key={r} className="bg-surface px-4 py-3">
            <div className="label truncate">
              {RESOLVERS[r].ip} <span className="text-muted/60">{r === 'cloudflare' ? 'CF' : 'GGL'}</span>
            </div>
            <div className="mono mt-1 text-2xl tabular-nums">
              {t.count - t.failures > 0 ? t.median : '—'}
              <span className="text-sm text-muted">ms</span>
            </div>
            <div className={`mono mt-1 text-[11px] tabular-nums ${t.failures ? 'text-bad' : 'text-muted'}`}>
              med · maks {t.max}ms{t.failures ? ` · ${t.failures} hata` : ''}
            </div>
          </div>
        );
      })}
      <div className="bg-surface px-4 py-3" title={ds.note}>
        <div className="label">DNSSEC</div>
        <div className={`mono mt-1 text-lg font-semibold ${dsMeta.c}`}>{dsMeta.t}</div>
        <div className="mono mt-1 text-[11px] text-muted">
          AD {RESOLVER_IDS.map((r) => (ds.perResolver[r] === null ? '?' : ds.perResolver[r] ? '1' : '0')).join(' / ')}
        </div>
      </div>
      <div className="bg-surface px-4 py-3">
        <div className="label">yayılım · skor</div>
        <div className="mono mt-1 text-lg">
          {fails > 0 && <span className="text-bad">{fails} HATA </span>}
          {diffs > 0 && <span className="text-warn">{diffs} DIFF</span>}
          {fails === 0 && diffs === 0 && <span className={lookup.nxdomain ? 'text-muted' : 'text-ok'}>{lookup.nxdomain ? 'NXDOMAIN' : 'tutarlı'}</span>}
        </div>
        <div className="mono mt-1 text-[11px] text-muted tabular-nums">
          {audit ? (
            <a href="#score" className={`hover:underline ${audit.score >= 80 ? 'text-ok' : audit.score >= 50 ? 'text-warn' : 'text-bad'}`}>
              {audit.score}/100
            </a>
          ) : lookup.nxdomain ? (
            'denetim yok'
          ) : (
            '…'
          )}
        </div>
      </div>
    </div>
  );
}
