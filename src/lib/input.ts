/**
 * Girdi temizleyici: URL, e-posta adresi, port, yol, www. önekini ayıklar; IDN'yi punycode'a çevirir.
 *   "https://www.Site.com.tr:8443/a?b=1#c" → "site.com.tr"
 *   "ali@ornek.com"                       → "ornek.com"
 */
export type CleanResult = { ok: true; domain: string; changed: boolean } | { ok: false; error: string };

// Lookbehind kullanılmıyor: Safari 16.4 öncesi onu tanımaz ve tüm modül yüklenemez.
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function cleanDomainInput(input: string): CleanResult {
  const original = input;
  let s = input.trim().toLowerCase();
  if (!s) return { ok: false, error: 'Bir alan adı girin.' };

  // e-posta adresi → alan kısmı
  if (/^[^\s/@:]+@[^\s/@]+$/.test(s)) s = s.split('@')[1]!;
  // mailto: veya şema
  s = s.replace(/^mailto:/, '');
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(s)) s = `http://${s}`;

  let hostname: string;
  try {
    hostname = new URL(s).hostname; // IDN → punycode, kullanıcı:parola@, port, yol ve sorgu ayıklanır
  } catch {
    return { ok: false, error: `"${original.trim()}" geçerli bir alan adına çevrilemedi.` };
  }
  hostname = hostname.replace(/\.$/, '').replace(/^www\./, '');

  if (/^\[.*\]$/.test(hostname) || /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname))
    return { ok: false, error: 'IP adresi değil, alan adı girin (ör. ornek.com).' };
  if (!hostname.includes('.')) return { ok: false, error: `"${hostname}" bir TLD içermiyor (ör. ${hostname}.com).` };
  if (hostname.length > 253) return { ok: false, error: 'Alan adı 253 karakterden uzun olamaz.' };
  const labels = hostname.split('.');
  const bad = labels.find((l) => !LABEL.test(l));
  if (bad !== undefined) return { ok: false, error: `Geçersiz etiket: "${bad || '(boş)'}".` };
  if (/^\d+$/.test(labels[labels.length - 1]!)) return { ok: false, error: 'TLD sayısal olamaz.' };

  return { ok: true, domain: hostname, changed: hostname !== original.trim().toLowerCase() };
}
