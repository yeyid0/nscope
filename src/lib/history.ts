const KEY = 'nscope:history:v1';
const MAX = 8;

export interface HistoryEntry {
  domain: string;
  at: string;
  score?: number;
}

export function loadHistory(): HistoryEntry[] {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return [];
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((e): e is HistoryEntry => typeof e === 'object' && e !== null && typeof (e as HistoryEntry).domain === 'string')
      .slice(0, MAX);
  } catch {
    return [];
  }
}

function save(list: HistoryEntry[]) {
  try {
    localStorage.setItem(KEY, JSON.stringify(list));
  } catch {
    /* gizli mod / kota: geçmiş tutulmaz */
  }
}

export function pushHistory(entry: HistoryEntry): HistoryEntry[] {
  const list = [entry, ...loadHistory().filter((e) => e.domain !== entry.domain)].slice(0, MAX);
  save(list);
  return list;
}

export function removeHistory(domain: string): HistoryEntry[] {
  const list = loadHistory().filter((e) => e.domain !== domain);
  save(list);
  return list;
}

export function clearHistory(): HistoryEntry[] {
  save([]);
  return [];
}
