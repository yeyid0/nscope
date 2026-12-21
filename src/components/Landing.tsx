import type { HistoryEntry } from '../lib/history';

const SAMPLES = ['cloudflare.com', 'github.com', 'openai.com'];

function ago(iso: string): string {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return 'az önce';
  if (s < 3600) return `${Math.floor(s / 60)} dk`;
  if (s < 86400) return `${Math.floor(s / 3600)} sa`;
  return `${Math.floor(s / 86400)} gün`;
}

const scoreTone = (n: number) => (n >= 80 ? 'text-ok' : n >= 50 ? 'text-warn' : 'text-bad');

interface Props {
  history: HistoryEntry[];
  onPick: (d: string) => void;
  onRemove: (d: string) => void;
  onClear: () => void;
}

export function Landing({ history, onPick, onRemove, onClear }: Props) {
  return (
    <div className="grid gap-px border border-line bg-line md:grid-cols-12">
      <div className="bg-bg md:col-span-7">
        <div className="flex h-10 items-center justify-between border-b border-line px-4">
          <h2 className="label">Son sorgular</h2>
          {history.length > 0 && (
            <button onClick={onClear} className="mono text-[11px] text-muted hover:text-fg">
              temizle
            </button>
          )}
        </div>
        {history.length === 0 ? (
          <p className="px-4 py-6 text-sm text-muted">Henüz sorgu yok. Taradığınız son 8 alan adı bu tarayıcıda saklanır.</p>
        ) : (
          <ul>
            {history.map((h) => (
              <li key={h.domain} className="group flex items-center border-b border-line last:border-b-0">
                <button onClick={() => onPick(h.domain)} className="mono flex min-w-0 flex-1 items-center gap-4 px-4 py-2.5 text-left text-sm hover:bg-surface">
                  <span className="truncate">{h.domain}</span>
                  <span className="ml-auto flex shrink-0 items-center gap-4 text-xs">
                    {typeof h.score === 'number' && <span className={scoreTone(h.score)}>{String(h.score).padStart(3, ' ')}</span>}
                    <span className="w-12 text-right text-muted">{ago(h.at)}</span>
                  </span>
                </button>
                <button
                  onClick={() => onRemove(h.domain)}
                  className="mono px-3 py-2.5 text-xs text-muted opacity-0 group-hover:opacity-100 hover:text-bad focus:opacity-100"
                  aria-label={`${h.domain} geçmişten sil`}
                >
                  ✕
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="flex flex-col bg-bg md:col-span-5">
        <div className="flex h-10 items-center border-b border-line px-4">
          <h2 className="label">Hızlı test</h2>
        </div>
        <ul>
          {SAMPLES.map((d) => (
            <li key={d} className="border-b border-line">
              <button onClick={() => onPick(d)} className="mono flex w-full items-center justify-between px-4 py-2.5 text-left text-sm hover:bg-surface">
                {d}
                <span className="text-xs text-muted">↵</span>
              </button>
            </li>
          ))}
        </ul>
        <dl className="mt-auto space-y-3 px-4 py-5 text-xs leading-5 text-muted">
          <div>
            <dt className="mono text-fg">18 paralel DoH isteği</dt>
            <dd>8 kayıt tipi + _dmarc, her biri hem 1.1.1.1 hem 8.8.8.8'e. Sunucu yok; istekler bu sekmeden doğrudan gider.</dd>
          </div>
          <div>
            <dt className="mono text-fg">?domain=ornek.com</dt>
            <dd>Adres çubuğundaki bağlantı paylaşıldığında tarama kendiliğinden başlar.</dd>
          </div>
        </dl>
      </div>
    </div>
  );
}
