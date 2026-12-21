# NSCOPE

Tarayıcıda çalışan DNS, yayılım ve e-posta güvenliği denetleyicisi. Sunucu, proxy veya API anahtarı yok: her sorgu tarayıcıdan doğrudan Cloudflare (`1.1.1.1`) ve Google (`8.8.8.8`) DNS-over-HTTPS JSON uç noktalarına gider.

## Ne yapar

- **Resolver farkı:** `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, `CAA`, `SOA` ve `_dmarc` TXT kayıtlarını iki resolver'a paralel sorar (18 istek), yanıtları normalize edip karşılaştırır, her birinin süresini ayrı ölçer. Uyuşmayan gruplar `DIFF` olarak işaretlenir.
- **DNSSEC:** Yanıttaki `AD` bayrağını okur. SERVFAIL gelirse `cd=1` ile tekrar sorar; doğrulama kapalıyken yanıt geliyorsa imza zincirini bozuk (bogus) olarak raporlar.
- **SPF:** Mekanizmaları ayrıştırır, `include`/`redirect` zincirini özyinelemeli çözerek RFC 7208'in 10 lookup sınırına göre sayar, void lookup ve `all` niteleyicisini değerlendirir.
- **DMARC:** `p`, `sp`, `pct`, `rua`, `ruf`, `adkim`, `aspf` etiketlerini ayrıştırır.
- **DKIM (isteğe bağlı):** `default`, `google`, `selector1`, `selector2`, `k1`, `mail`, `cf2024-1` selector'larını tarar, anahtar tipini ve yaklaşık RSA boyutunu gösterir.
- **Sağlayıcı tespiti:** NS, MX, SPF include, TXT doğrulama kayıtları, CNAME ve IP aralıklarından altyapıyı çıkarır; her eşleşmenin yanında onu tetikleyen kayıt görünür.
- **Sağlık skoru (0–100):** Sabit ağırlıklı 11 kuralın toplamı. Eksik her kural için tek cümlelik açıklama ve kopyalanabilir örnek zone kaydı verir.
- **Dışa aktarma:** `dig` tarzı çıktı, ham JSON veya Markdown tablo. Son 8 sorgu `localStorage`'da tutulur. `?domain=ornek.com` bağlantısı taramayı doğrudan başlatır.

## Geliştirme

```bash
npm install
npm run dev        # http://localhost:5173
npm run typecheck  # tsc --noEmit
npm run build      # dist/
```

## Yayınlama (Cloudflare Pages)

- Build komutu: `npm run build`
- Çıktı klasörü: `dist`

`public/_headers`, sayfanın yalnızca `cloudflare-dns.com` ve `dns.google` adreslerine bağlanmasına izin veren bir Content-Security-Policy ekler.

## Yapı

```
src/lib/dns.ts        DoH istemcisi, normalizasyon, resolver karşılaştırması, DNSSEC
src/lib/mailAudit.ts  SPF / DMARC / DKIM analizi ve skor kuralları
src/lib/providers.ts  Sağlayıcı tespit kuralları
src/lib/input.ts      URL / e-posta / IDN girdi temizleyici
src/lib/export.ts     dig, JSON, Markdown çıktıları
src/components/       Arayüz
```

Vite + React + TypeScript + Tailwind CSS.

## Lisans

[MIT](LICENSE)
