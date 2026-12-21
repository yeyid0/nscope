import { useMemo, useState } from 'react';
import type { LookupResult } from '../lib/dns';
import { toDig, toJson, toMarkdown, type ExportFormat } from '../lib/export';
import type { AuditResult, DkimHit } from '../lib/mailAudit';
import { CopyButton, Section } from './ui';

const FORMATS: { id: ExportFormat; label: string; ext: string; mime: string }[] = [
  { id: 'dig', label: 'dig', ext: 'txt', mime: 'text/plain' },
  { id: 'json', label: 'JSON', ext: 'json', mime: 'application/json' },
  { id: 'md', label: 'Markdown', ext: 'md', mime: 'text/markdown' },
];

export function ExportPanel({ lookup, audit, dkim }: { lookup: LookupResult; audit: AuditResult | null; dkim: DkimHit[] | null }) {
  const [fmt, setFmt] = useState<ExportFormat>('dig');
  const text = useMemo(
    () => (fmt === 'dig' ? toDig(lookup, audit) : fmt === 'json' ? toJson(lookup, audit, dkim) : toMarkdown(lookup, audit, dkim)),
    [fmt, lookup, audit, dkim],
  );
  const meta = FORMATS.find((f) => f.id === fmt)!;

  const download = () => {
    const blob = new Blob([text], { type: `${meta.mime};charset=utf-8` });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `nscope-${lookup.domain}-${lookup.startedAt.slice(0, 10)}.${meta.ext}`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <Section
      id="export"
      title="Dışa aktar"
      aside={
        <div className="flex items-center gap-2">
          <span className="mono text-[11px] text-muted tabular-nums">{text.split('\n').length} satır</span>
          <CopyButton text={text} label={`${meta.label} kopyala`} />
          <button onClick={download} className="mono border border-line px-1.5 py-0.5 text-[11px] leading-4 text-muted hover:border-muted hover:text-fg">
            .{meta.ext} indir
          </button>
        </div>
      }
    >
      <div role="tablist" className="flex border-b border-line">
        {FORMATS.map((f) => (
          <button
            key={f.id}
            role="tab"
            aria-selected={fmt === f.id}
            onClick={() => setFmt(f.id)}
            className={`mono border-r border-line px-4 py-2 text-xs ${fmt === f.id ? 'bg-fg text-bg' : 'text-muted hover:text-fg'}`}
          >
            {f.label}
          </button>
        ))}
      </div>
      <pre className="mono max-h-[420px] overflow-auto bg-bg px-4 py-3 text-[11px] leading-[17px] text-muted">{text}</pre>
    </Section>
  );
}
