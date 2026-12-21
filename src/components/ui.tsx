import { useEffect, useRef, useState, type ReactNode } from 'react';
import type { MatchState, QueryState } from '../lib/dns';
import type { RuleStatus } from '../lib/mailAudit';

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  }
}

export function CopyButton({ text, label = 'kopyala', className = '' }: { text: string; label?: string; className?: string }) {
  const [state, setState] = useState<'idle' | 'ok' | 'fail'>('idle');
  const t = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(t.current), []);
  return (
    <button
      type="button"
      onClick={async (e) => {
        e.stopPropagation();
        const ok = await copyText(text);
        setState(ok ? 'ok' : 'fail');
        window.clearTimeout(t.current);
        t.current = window.setTimeout(() => setState('idle'), 1300);
      }}
      className={`mono shrink-0 border border-line px-1.5 py-0.5 text-[11px] leading-4 transition-colors hover:border-muted hover:text-fg ${
        state === 'ok' ? 'border-ok text-ok' : state === 'fail' ? 'border-bad text-bad' : 'text-muted'
      } ${className}`}
      aria-label={`${label}: ${text.slice(0, 60)}`}
    >
      {state === 'ok' ? 'kopyalandı' : state === 'fail' ? 'hata' : label}
    </button>
  );
}

export const MATCH_META: Record<MatchState, { text: string; glyph: string; cls: string }> = {
  match: { text: 'EŞLEŞİYOR', glyph: '=', cls: 'text-ok border-ok/60' },
  empty: { text: 'KAYIT YOK', glyph: '∅', cls: 'text-muted border-line' },
  diff: { text: 'DIFF', glyph: '≠', cls: 'text-warn border-warn' },
  degraded: { text: 'TEK TARAF', glyph: '½', cls: 'text-warn border-warn/60' },
  failed: { text: 'HATA', glyph: '!', cls: 'text-bad border-bad' },
};

export function MatchBadge({ state }: { state: MatchState }) {
  const m = MATCH_META[state];
  return <span className={`mono border px-1.5 text-[11px] leading-[18px] font-semibold tracking-wider ${m.cls}`}>{m.text}</span>;
}

export const STATE_SHORT: Record<QueryState, string> = {
  noerror: 'OK', nxdomain: 'NXDOMAIN', servfail: 'SERVFAIL', dnserror: 'RCODE', timeout: 'TIMEOUT',
  network: 'AĞ', http: 'HTTP', parse: 'PARSE', aborted: 'İPTAL',
};

export const stateTone = (s: QueryState) =>
  s === 'noerror' ? 'text-fg' : s === 'nxdomain' ? 'text-muted' : s === 'aborted' ? 'text-muted' : 'text-bad';

export const RULE_META: Record<RuleStatus, { glyph: string; cls: string; label: string }> = {
  pass: { glyph: '✓', cls: 'text-ok', label: 'geçti' },
  warn: { glyph: '!', cls: 'text-warn', label: 'uyarı' },
  fail: { glyph: '✕', cls: 'text-bad', label: 'eksik' },
  skip: { glyph: '–', cls: 'text-muted', label: 'ölçülmedi' },
};

export function Section({ id, title, aside, children, className = '' }: { id?: string; title: string; aside?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section id={id} className={`border border-line bg-surface ${className}`}>
      <header className="flex min-h-10 items-center justify-between gap-3 border-b border-line px-4 py-2">
        <h2 className="label">{title}</h2>
        {aside}
      </header>
      {children}
    </section>
  );
}

export function Spinner({ text }: { text: string }) {
  const frames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
  const [i, setI] = useState(0);
  useEffect(() => {
    const id = window.setInterval(() => setI((x) => (x + 1) % frames.length), 80);
    return () => window.clearInterval(id);
  }, [frames.length]);
  return (
    <span className="mono text-xs text-muted">
      <span className="mr-2 inline-block w-3 text-fg">{frames[i]}</span>
      {text}
    </span>
  );
}
