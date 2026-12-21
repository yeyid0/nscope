import { GROUP_KEYS, RESOLVERS, RESOLVER_IDS, type GroupKey, type MatchState, type QueryResult, type ResolverId } from '../lib/dns';
import { MATCH_META, STATE_SHORT, stateTone } from './ui';

export type PartialMap = Partial<Record<GroupKey, Partial<Record<ResolverId, QueryResult>>>>;

interface Props {
  cells: PartialMap;
  matches?: Partial<Record<GroupKey, MatchState>>;
  onJump?: (key: GroupKey) => void;
}

/**
 * 9 sorgu grubu × 2 resolver telemetri matrisi.
 * Yükleme sırasında her hücre yanıt geldikçe dolar; sonuçta aynı matris özet olarak kalır.
 */
export function QueryMatrix({ cells, matches, onJump }: Props) {
  const msTone = (q: QueryResult) =>
    q.state !== 'noerror' ? stateTone(q.state) : q.ms > 400 ? 'text-warn' : 'text-fg';

  return (
    <div className="overflow-x-auto border border-line">
      <table className="mono w-full min-w-[720px] border-collapse text-xs tabular-nums">
        <thead>
          <tr className="border-b border-line">
            <th scope="col" className="w-36 px-3 py-2 text-left font-normal text-muted">resolver</th>
            {GROUP_KEYS.map((k) => (
              <th key={k} scope="col" className="border-l border-line p-0 font-semibold">
                <button
                  onClick={() => onJump?.(k)}
                  disabled={!onJump}
                  className="w-full px-2 py-2 text-center hover:bg-surface disabled:cursor-default disabled:hover:bg-transparent"
                >
                  {k === 'DMARC' ? '_dmarc' : k}
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {RESOLVER_IDS.map((r) => (
            <tr key={r} className="border-b border-line">
              <th scope="row" className="px-3 py-2 text-left font-normal">
                <span className="text-fg">{RESOLVERS[r].ip}</span> <span className="text-muted">{r === 'cloudflare' ? 'CF' : 'GGL'}</span>
              </th>
              {GROUP_KEYS.map((k) => {
                const q = cells[k]?.[r];
                return (
                  <td key={k} className={`border-l border-line px-2 py-2 text-center ${q ? 'cell-in' : ''}`}>
                    {!q ? (
                      <span className="text-muted/40">····</span>
                    ) : q.state === 'noerror' ? (
                      <span className={msTone(q)} title={`${q.answers.length} kayıt · ${q.ms} ms`}>
                        {q.ms}
                        <span className="text-muted">ms</span>
                      </span>
                    ) : (
                      <span className={stateTone(q.state)} title={q.error}>
                        {STATE_SHORT[q.state] === 'NXDOMAIN' ? 'NX' : STATE_SHORT[q.state]}
                      </span>
                    )}
                  </td>
                );
              })}
            </tr>
          ))}
          <tr>
            <th scope="row" className="px-3 py-2 text-left font-normal text-muted">fark</th>
            {GROUP_KEYS.map((k) => {
              const m = matches?.[k];
              const meta = m ? MATCH_META[m] : null;
              return (
                <td key={k} className="border-l border-line px-2 py-2 text-center">
                  {meta ? (
                    <span className={`font-semibold ${meta.cls.split(' ')[0]}`} title={meta.text}>
                      {m === 'diff' ? 'DIFF' : meta.glyph}
                    </span>
                  ) : (
                    <span className="text-muted/40">·</span>
                  )}
                </td>
              );
            })}
          </tr>
        </tbody>
      </table>
    </div>
  );
}
