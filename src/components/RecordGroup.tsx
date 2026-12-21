import { useState } from 'react';
import { RESOLVERS, RESOLVER_IDS, type GroupResult, type ResolverId } from '../lib/dns';
import { CopyButton, MatchBadge, STATE_SHORT, stateTone } from './ui';

const COLLAPSE_AT = 10;

const DIFF_HINT: Partial<Record<string, string>> = {
  A: 'Anycast veya GeoDNS kullanan alanlarda iki resolver farklı uç noktalara yönlendirilebilir; bu her zaman yayılım sorunu değildir. TTL dolunca tekrar bakın.',
  AAAA: 'Anycast veya GeoDNS kullanan alanlarda iki resolver farklı uç noktalara yönlendirilebilir; bu her zaman yayılım sorunu değildir.',
  SOA: 'SOA serial farkı, bölgede yapılan son değişikliğin bir resolver önbelleğinde henüz görünmediğini gösterir.',
  NS: 'NS farkı genellikle yeni bir sağlayıcıya geçişte görülür; eski NS kayıtlarının TTL süresi dolana kadar sürer.',
};

export function RecordGroup({ group }: { group: GroupResult }) {
  const [open, setOpen] = useState(false);
  const { results, shared, onlyIn, match } = group;
  const rows: { value: string; side: 'both' | ResolverId }[] = [
    ...shared.map((value) => ({ value, side: 'both' as const })),
    ...onlyIn.cloudflare.map((value) => ({ value, side: 'cloudflare' as const })),
    ...onlyIn.google.map((value) => ({ value, side: 'google' as const })),
  ];
  const visible = open ? rows : rows.slice(0, COLLAPSE_AT);
  const ttl = (r: ResolverId, v: string) => results[r].answers.find((a) => a.value === v)?.ttl;
  const errs = RESOLVER_IDS.filter((r) => results[r].state !== 'noerror');
  const chain = RESOLVER_IDS.map((r) => results[r].chain).find((c) => c.length > 0);
  const stateDiffers = results.cloudflare.state !== results.google.state;

  return (
    <article id={`g-${group.key}`} className="scroll-mt-4 border-b border-line last:border-b-0">
      <header className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 pt-3 pb-2">
        <h3 className="mono w-14 text-sm font-bold">{group.key === 'DMARC' ? 'DMARC' : group.key}</h3>
        <span className="mono min-w-0 truncate text-xs text-muted">
          {group.name} <span className="text-muted/60">{group.qtype}</span>
        </span>
        <MatchBadge state={match} />
        <span className="mono ml-auto text-[11px] text-muted tabular-nums">
          {RESOLVER_IDS.map((r, i) => (
            <span key={r}>
              {i > 0 && <span className="px-1.5 text-line">│</span>}
              {RESOLVERS[r].ip} <span className={stateTone(results[r].state)}>{results[r].state === 'noerror' ? `${results[r].ms}ms` : STATE_SHORT[results[r].state]}</span>
            </span>
          ))}
        </span>
      </header>

      {errs.length > 0 && (
        <ul className="mono space-y-0.5 px-4 pb-2 text-[11px] leading-4">
          {errs.map((r) => (
            <li key={r} className={stateTone(results[r].state)}>
              {RESOLVERS[r].ip} → {STATE_SHORT[results[r].state]}
              {results[r].error ? <span className="text-muted"> · {results[r].error}</span> : null}
            </li>
          ))}
          {stateDiffers && !errs.every((r) => results[r].state === 'aborted') && (
            <li className="text-warn">İki resolver farklı yanıt kodu döndürdü: biri bölgeyi görüyor, diğeri görmüyor.</li>
          )}
        </ul>
      )}

      {chain && (
        <p className="mono px-4 pb-2 text-[11px] text-muted">
          ↳ CNAME zinciri: {chain.map((c) => `${c.name} → ${c.value}`).join(' → ')}
        </p>
      )}

      {rows.length > 0 && (
        <div className="overflow-x-auto">
          <table className="mono w-full border-collapse text-xs tabular-nums">
            <thead>
              <tr className="border-y border-line text-[10px] tracking-wider text-muted uppercase">
                <th className="px-4 py-1.5 text-left font-normal">değer</th>
                <th className="hidden w-20 px-2 py-1.5 text-right font-normal sm:table-cell">ttl 1.1.1.1</th>
                <th className="hidden w-20 px-2 py-1.5 text-right font-normal sm:table-cell">ttl 8.8.8.8</th>
                <th className="w-16 px-2 py-1.5 sm:w-20 sm:px-4" aria-label="kopyala" />
              </tr>
            </thead>
            <tbody>
              {visible.map((row) => {
                const one = row.side !== 'both';
                return (
                  <tr key={`${row.side}|${row.value}`} className={`border-b border-line/60 last:border-b-0 hover:bg-bg ${one ? 'bg-warn/[0.06]' : ''}`}>
                    <td className={`px-4 py-1.5 align-top break-all ${one ? 'border-l-2 border-warn pl-[14px]' : ''}`}>
                      {row.value}
                      <span className="mt-0.5 block text-[10px] text-muted sm:hidden">
                        {RESOLVER_IDS.map((r) => {
                          const t = ttl(r, row.value);
                          return (
                            <span key={r} className="mr-3">
                              {r === 'cloudflare' ? 'CF' : 'GGL'} <span className={t === undefined ? 'text-warn' : ''}>{t !== undefined ? `${t}s` : 'yok'}</span>
                            </span>
                          );
                        })}
                      </span>
                    </td>
                    {RESOLVER_IDS.map((r) => {
                      const t = ttl(r, row.value);
                      return (
                        <td key={r} className="hidden px-2 py-1.5 text-right align-top sm:table-cell">
                          {t !== undefined ? <span className="text-muted">{t}s</span> : <span className="text-warn">yok</span>}
                        </td>
                      );
                    })}
                    <td className="px-2 py-1 text-right align-top sm:px-4">
                      <CopyButton text={row.value} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {rows.length > COLLAPSE_AT && (
        <button onClick={() => setOpen((o) => !o)} className="mono w-full border-t border-line px-4 py-1.5 text-left text-[11px] text-muted hover:text-fg">
          {open ? '▴ daralt' : `▾ ${rows.length - COLLAPSE_AT} kayıt daha`}
        </button>
      )}

      {match === 'diff' && (onlyIn.cloudflare.length > 0 || onlyIn.google.length > 0) && (
        <p className="border-t border-line px-4 py-2 text-[11px] leading-4 text-warn">
          <span className="mono">
            yalnız 1.1.1.1: {onlyIn.cloudflare.length} · yalnız 8.8.8.8: {onlyIn.google.length}
          </span>
          {DIFF_HINT[group.qtype] && group.key !== 'DMARC' && <span className="text-muted"> — {DIFF_HINT[group.qtype]}</span>}
        </p>
      )}

      {rows.length === 0 && errs.length === 0 && <p className="px-4 pb-3 text-xs text-muted">NODATA: isim var ama bu tipte kayıt yok.</p>}
    </article>
  );
}
