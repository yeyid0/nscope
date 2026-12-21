import type { AuditResult, ScoreRule } from '../lib/mailAudit';
import { CopyButton, RULE_META, Section, Spinner } from './ui';

const tone = (n: number) => (n >= 80 ? 'text-ok' : n >= 50 ? 'text-warn' : 'text-bad');
const fill = (r: ScoreRule) => (r.status === 'pass' ? 'bg-ok' : r.status === 'warn' ? 'bg-warn' : 'bg-bad');

/** Skor çubuğu: her kural ağırlığı kadar yer kaplar; dolu kısım kazanılan puan. */
function WeightBar({ rules }: { rules: ScoreRule[] }) {
  return (
    <div className="flex h-2 gap-px" role="img" aria-label="Kural ağırlıklarına göre skor dağılımı">
      {rules.map((r) => (
        <div key={r.id} className="relative bg-line" style={{ flexGrow: r.max }} title={`${r.title}: ${r.earned}/${r.max}`}>
          <div className={`absolute inset-y-0 left-0 ${fill(r)}`} style={{ width: `${(r.earned / r.max) * 100}%` }} />
        </div>
      ))}
    </div>
  );
}

function Rule({ r }: { r: ScoreRule }) {
  const m = RULE_META[r.status];
  return (
    <li className="border-b border-line px-4 py-3 last:border-b-0">
      <div className="flex items-baseline gap-3">
        <span className={`mono w-3 text-sm font-bold ${m.cls}`} aria-label={m.label}>
          {m.glyph}
        </span>
        <span className="text-sm font-medium">{r.title}</span>
        <span className="mono ml-auto text-xs tabular-nums">
          <span className={r.earned === r.max ? 'text-fg' : m.cls}>{String(r.earned).padStart(2, ' ')}</span>
          <span className="text-muted">/{r.max}</span>
        </span>
      </div>
      <p className="mt-1 pl-6 text-xs leading-5 text-muted">{r.detail}</p>
      {r.fix && (
        <div className="mt-2 ml-6 flex items-start gap-2 border border-line bg-bg">
          <pre className="mono min-w-0 flex-1 px-3 py-2 text-[11px] leading-4 whitespace-pre-wrap break-all text-fg">{r.fix}</pre>
          <CopyButton text={r.fix} className="m-1.5" />
        </div>
      )}
    </li>
  );
}

export function ScoreLedger({ audit, loading }: { audit: AuditResult | null; loading: boolean }) {
  if (!audit) {
    return (
      <Section title="Altyapı & mail sağlık skoru">
        <div className="px-4 py-6">{loading ? <Spinner text="SPF include zinciri çözülüyor, kurallar hesaplanıyor…" /> : <p className="text-xs text-muted">Denetim çalıştırılamadı.</p>}</div>
      </Section>
    );
  }
  const groups = ['DNS', 'E-posta'] as const;
  const missing = audit.rules.filter((r) => r.earned < r.max && r.status !== 'skip').length;
  return (
    <Section id="score" title="Altyapı & mail sağlık skoru" aside={<span className="mono text-[11px] text-muted">{audit.rules.length} kural · {missing} eksik</span>}>
      <div className="space-y-3 border-b border-line px-4 py-4">
        <div className="flex items-end gap-3">
          <span className={`mono text-6xl leading-none font-semibold tracking-tight tabular-nums ${tone(audit.score)}`}>{audit.score}</span>
          <span className="mono pb-1 text-sm text-muted">/100</span>
        </div>
        <WeightBar rules={audit.rules} />
        <p className="text-[11px] leading-4 text-muted">
          Puanlar sabit ağırlıklıdır ve aşağıdaki kuralların toplamıdır. DKIM, selector'ı tahmin gerektirdiği için skora katılmaz.
        </p>
      </div>
      {groups.map((g) => (
        <div key={g}>
          <h3 className="label border-b border-line bg-bg px-4 py-1.5">
            {g} · {audit.rules.filter((r) => r.group === g).reduce((s, r) => s + r.earned, 0)}/
            {audit.rules.filter((r) => r.group === g).reduce((s, r) => s + r.max, 0)}
          </h3>
          <ul>
            {audit.rules
              .filter((r) => r.group === g)
              .map((r) => (
                <Rule key={r.id} r={r} />
              ))}
          </ul>
        </div>
      ))}
    </Section>
  );
}
