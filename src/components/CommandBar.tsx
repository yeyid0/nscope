import { useEffect, useRef, useState } from 'react';
import { cleanDomainInput } from '../lib/input';

interface Props {
  initial: string;
  busy: boolean;
  onSubmit: (domain: string) => void;
}

export function CommandBar({ initial, busy, onSubmit }: Props) {
  const [value, setValue] = useState(initial);
  const [error, setError] = useState<string | null>(null);
  const [cleaned, setCleaned] = useState<string | null>(null);
  const ref = useRef<HTMLInputElement>(null);

  useEffect(() => setValue(initial), [initial]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const el = e.target as HTMLElement | null;
      const typing = el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.isContentEditable);
      if (e.key === '/' && !typing) {
        e.preventDefault();
        ref.current?.focus();
        ref.current?.select();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const submit = () => {
    const r = cleanDomainInput(value);
    if (!r.ok) {
      setError(r.error);
      setCleaned(null);
      return;
    }
    setError(null);
    setCleaned(r.changed ? r.domain : null);
    setValue(r.domain);
    onSubmit(r.domain);
  };

  return (
    <div>
      <form
        className={`flex items-stretch border bg-surface ${error ? 'border-bad' : 'border-line focus-within:border-muted'}`}
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
        role="search"
      >
        <label htmlFor="q" className="mono hidden select-none items-center border-r border-line px-4 text-sm text-muted sm:flex">
          $&nbsp;<span className="text-fg">nscope</span>
        </label>
        <input
          id="q"
          ref={ref}
          autoFocus
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
            if (error) setError(null);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Escape') {
              setValue('');
              setError(null);
            }
          }}
          placeholder="ornek.com, https://www.ornek.com/yol ya da ali@ornek.com"
          spellCheck={false}
          autoCapitalize="none"
          autoComplete="off"
          inputMode="url"
          aria-invalid={!!error}
          aria-describedby="q-hint"
          className="mono min-w-0 flex-1 bg-transparent px-4 py-4 text-base text-fg placeholder:text-muted/50 focus:outline-none sm:text-lg"
        />
        <kbd className="mono hidden items-center px-3 text-[11px] text-muted md:flex" aria-hidden>
          /
        </kbd>
        <button
          type="submit"
          disabled={busy}
          className="mono border-l border-line px-5 text-sm font-semibold text-fg transition-colors hover:bg-fg hover:text-bg disabled:cursor-wait disabled:text-muted disabled:hover:bg-transparent"
        >
          {busy ? 'SORGULANIYOR' : 'TARA ↵'}
        </button>
      </form>
      <p id="q-hint" className="mono mt-2 min-h-5 text-xs" aria-live="polite">
        {error ? (
          <span className="text-bad">✕ {error}</span>
        ) : cleaned ? (
          <span className="text-muted">
            girdi temizlendi → <span className="text-fg">{cleaned}</span>
          </span>
        ) : null}
      </p>
    </div>
  );
}
