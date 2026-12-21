import { CATEGORY_ORDER, type ProviderHit } from '../lib/providers';
import { Section } from './ui';

export function Providers({ hits }: { hits: ProviderHit[] }) {
  const cats = CATEGORY_ORDER.filter((c) => hits.some((h) => h.category === c));
  return (
    <Section title="Altyapı sağlayıcıları" aside={<span className="mono text-[11px] text-muted">kalıp eşleşmesi · {hits.length}</span>}>
      {hits.length === 0 ? (
        <p className="px-4 py-4 text-sm text-muted">NS, MX, TXT, CNAME veya IP aralıklarında bilinen bir sağlayıcı kalıbı bulunamadı.</p>
      ) : (
        <div className="grid gap-px bg-line sm:grid-cols-2 lg:grid-cols-3">
          {cats.map((c) => (
            <div key={c} className="bg-surface px-4 py-3">
              <h3 className="label mb-2">{c}</h3>
              <ul className="space-y-1.5">
                {hits
                  .filter((h) => h.category === c)
                  .map((h) => (
                    <li key={h.name} className="min-w-0">
                      <span className="text-sm">{h.name}</span>
                      <span className="mono block truncate text-[11px] text-muted" title={h.evidence}>
                        ← {h.evidence}
                      </span>
                    </li>
                  ))}
              </ul>
            </div>
          ))}
          {/* boş hücre doldurma: ızgara çizgisi kesintisiz kalsın */}
          {Array.from({ length: (3 - (cats.length % 3)) % 3 }, (_, i) => (
            <div key={`f${i}`} className="hidden bg-surface lg:block" />
          ))}
        </div>
      )}
    </Section>
  );
}
