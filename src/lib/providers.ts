/**
 * NS / MX / TXT / CNAME / A / CAA kalıplarından altyapı sağlayıcısı tespiti.
 * Her eşleşme, onu tetikleyen kaydı (evidence) ile birlikte döner; kara kutu yok.
 */

export type ProviderCategory = 'DNS' | 'Gelen posta' | 'Giden posta' | 'Barındırma / CDN' | 'Sertifika (CAA)' | 'Doğrulama';

export interface ProviderHit {
  category: ProviderCategory;
  name: string;
  evidence: string;
}

export interface ProviderInput {
  ns: string[];
  mx: string[]; // "10 aspmx.l.google.com"
  txt: string[];
  spfIncludes: string[]; // SPF ağacındaki tüm include/redirect hedefleri
  cname: string[];
  a: string[];
  aaaa: string[];
  caa: string[]; // `0 issue "letsencrypt.org"`
}

interface Rule {
  name: string;
  test: RegExp;
}

const NS_RULES: Rule[] = [
  { name: 'Cloudflare DNS', test: /\.ns\.cloudflare\.com$|^ns\d*\.cloudflare\.com$/ },
  { name: 'AWS Route 53', test: /awsdns-\d+\.(com|net|org|co\.uk)$/ },
  { name: 'Vercel DNS', test: /vercel-dns\.com$/ },
  { name: 'NS1 (IBM)', test: /nsone\.net$/ },
  { name: 'Google Cloud DNS', test: /googledomains\.com$|^ns-cloud-[a-e]\d\.googledomains\.com$/ },
  { name: 'Azure DNS', test: /azure-dns\.(com|net|org|info)$/ },
  { name: 'DigitalOcean', test: /^ns\d\.digitalocean\.com$/ },
  { name: 'Hetzner DNS', test: /(hetzner\.(com|de)|first-ns\.de|second-ns\.(de|com))$/ },
  { name: 'GoDaddy', test: /domaincontrol\.com$/ },
  { name: 'Namecheap', test: /registrar-servers\.com$/ },
  { name: 'Akamai Edge DNS', test: /akam\.net$|akamaiedge\.net$/ },
  { name: 'UltraDNS', test: /ultradns\.(com|net|org|biz|info|co\.uk)$/ },
  { name: 'Oracle Dyn', test: /dynect\.net$/ },
  { name: 'DNSimple', test: /dnsimple\.(com|net)$|dnsimple-edge\.(net|org)$/ },
  { name: 'Gandi', test: /gandi\.net$/ },
  { name: 'OVHcloud', test: /ovh\.(net|ca)$|anycast\.me$/ },
  { name: 'Wix', test: /wixdns\.net$/ },
  { name: 'Squarespace', test: /squarespacedns\.com$/ },
  { name: 'Yandex DNS', test: /yandex\.(net|ru)$/ },
  { name: 'Natro', test: /natrohost\.com$/ },
  { name: 'Turhost', test: /turhost\.com$/ },
  { name: 'İsimtescil', test: /isimtescil\.net$/ },
];

const MX_RULES: Rule[] = [
  { name: 'Google Workspace', test: /(aspmx\.l\.google\.com|googlemail\.com|smtp\.google\.com)$/ },
  { name: 'Microsoft 365', test: /mail\.protection\.outlook\.com$|mx\.microsoft$/ },
  { name: 'Proton Mail', test: /protonmail\.ch$|proton\.me$/ },
  { name: 'Zoho Mail', test: /zoho(mail)?\.(com|eu|in|com\.au|jp)$/ },
  { name: 'Yandex 360', test: /yandex\.(net|ru)$/ },
  { name: 'Fastmail', test: /messagingengine\.com$/ },
  { name: 'iCloud Mail', test: /mail\.icloud\.com$/ },
  { name: 'Cloudflare Email Routing', test: /mx\.cloudflare\.net$/ },
  { name: 'Amazon SES (gelen)', test: /inbound-smtp\.[a-z0-9-]+\.amazonaws\.com$/ },
  { name: 'Mimecast', test: /mimecast\.com$/ },
  { name: 'Proofpoint', test: /pphosted\.com$|ppe-hosted\.com$/ },
  { name: 'Barracuda', test: /barracudanetworks\.com$/ },
  { name: 'Mailgun', test: /mailgun\.org$/ },
  { name: 'GoDaddy Mail', test: /secureserver\.net$/ },
  { name: 'Yahoo', test: /yahoodns\.net$/ },
];

const SPF_RULES: Rule[] = [
  { name: 'Google Workspace', test: /^_spf\.google\.com$/ },
  { name: 'Microsoft 365', test: /^spf\.protection\.outlook\.com$/ },
  { name: 'Proton Mail', test: /^_spf\.protonmail\.ch$/ },
  { name: 'Zoho Mail', test: /zoho(mail)?\.(com|eu|in)$/ },
  { name: 'Yandex 360', test: /^_spf\.yandex\.(net|ru)$/ },
  { name: 'SendGrid', test: /sendgrid\.net$/ },
  { name: 'Mailgun', test: /mailgun\.org$/ },
  { name: 'Amazon SES', test: /amazonses\.com$/ },
  { name: 'Mailchimp / Mandrill', test: /servers\.mcsv\.net$|spf\.mandrillapp\.com$/ },
  { name: 'Salesforce', test: /_spf\.salesforce\.com$|exacttarget\.com$/ },
  { name: 'Zendesk', test: /mail\.zendesk\.com$/ },
  { name: 'HubSpot', test: /hubspotemail\.net$/ },
  { name: 'Postmark', test: /mtasv\.net$/ },
  { name: 'Brevo', test: /sendinblue\.com$|brevo\.com$/ },
  { name: 'Fastmail', test: /messagingengine\.com$/ },
  { name: 'iCloud Mail', test: /icloud\.com$/ },
  { name: 'Cloudflare Email Routing', test: /_spf\.mx\.cloudflare\.net$/ },
  { name: 'Freshdesk', test: /freshdesk\.com$/ },
];

const TXT_RULES: Rule[] = [
  { name: 'Google', test: /^google-site-verification=/ },
  { name: 'Microsoft 365', test: /^MS=ms\d+/i },
  { name: 'Meta (Facebook)', test: /^facebook-domain-verification=/ },
  { name: 'Apple', test: /^apple-domain-verification=/ },
  { name: 'Atlassian', test: /^atlassian-domain-verification=/ },
  { name: 'DocuSign', test: /^docusign=/ },
  { name: 'Stripe', test: /^stripe-verification=/ },
  { name: 'Zoom', test: /^ZOOM_verify_/i },
  { name: 'Slack', test: /^slack-domain-verification=/ },
  { name: 'Adobe', test: /^adobe-(idp-site|sign)-verification=/ },
  { name: 'GitHub', test: /^_?github-(pages-)?challenge/ },
  { name: 'Cisco Webex', test: /^cisco-ci-domain-verification=/ },
  { name: 'Yandex', test: /^yandex-verification:/ },
  { name: 'HubSpot', test: /^hubspot-developer-verification=/ },
  { name: 'Notion', test: /^notion-domain-verification=/ },
  { name: 'OpenAI', test: /^openai-domain-verification=/ },
  { name: 'Anthropic', test: /^anthropic-domain-verification/ },
  { name: 'Tailscale', test: /^TAILSCALE-/ },
  { name: 'Have I Been Pwned', test: /^have-i-been-pwned-verification=/ },
];

const CNAME_RULES: Rule[] = [
  { name: 'Vercel', test: /vercel-dns\.com$|vercel\.app$/ },
  { name: 'Netlify', test: /netlify\.(app|com)$/ },
  { name: 'GitHub Pages', test: /github\.io$/ },
  { name: 'Cloudflare Pages', test: /pages\.dev$/ },
  { name: 'AWS CloudFront', test: /cloudfront\.net$/ },
  { name: 'AWS ELB', test: /elb\.amazonaws\.com$/ },
  { name: 'Azure', test: /azurewebsites\.net$|azureedge\.net$|azurefd\.net$|trafficmanager\.net$/ },
  { name: 'Fastly', test: /fastly\.net$|fastlylb\.net$/ },
  { name: 'Akamai', test: /akamaiedge\.net$|edgekey\.net$|edgesuite\.net$/ },
  { name: 'Shopify', test: /myshopify\.com$|shops\.myshopify\.com$/ },
  { name: 'Heroku', test: /herokudns\.com$|herokuapp\.com$/ },
  { name: 'Fly.io', test: /fly\.dev$/ },
  { name: 'Render', test: /onrender\.com$/ },
  { name: 'Webflow', test: /webflow\.io$|proxy-ssl\.webflow\.com$/ },
  { name: 'Firebase Hosting', test: /web\.app$|firebaseapp\.com$/ },
];

/** IPv4 CIDR eşleşmeleri (kamuya açık, sağlayıcıların yayımladığı bloklar). */
const IP_RULES: { name: string; cidr: string[] }[] = [
  {
    name: 'Cloudflare (proxy)',
    cidr: [
      '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
      '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
      '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
    ],
  },
  { name: 'Vercel', cidr: ['76.76.21.0/24', '216.198.79.0/24', '66.33.60.0/24'] },
  { name: 'Netlify', cidr: ['75.2.60.5/32', '99.83.190.102/32'] },
  { name: 'GitHub Pages', cidr: ['185.199.108.0/22'] },
  { name: 'Fastly', cidr: ['151.101.0.0/16', '199.232.0.0/16'] },
];

const V6_RULES: Rule[] = [
  { name: 'Cloudflare (proxy)', test: /^(2606:4700|2803:f800|2405:b500|2405:8100|2a06:98c0|2c0f:f248):/ },
  { name: 'GitHub Pages', test: /^2606:50c0:800[0-3]:/ },
  { name: 'Fastly', test: /^2a04:4e42:/ },
];

const CAA_ISSUERS: Rule[] = [
  { name: "Let's Encrypt", test: /letsencrypt\.org/ },
  { name: 'DigiCert', test: /digicert\.com/ },
  { name: 'Sectigo', test: /sectigo\.com|comodoca\.com/ },
  { name: 'GlobalSign', test: /globalsign\.com/ },
  { name: 'Google Trust Services', test: /pki\.goog/ },
  { name: 'Amazon', test: /amazon(trust)?\.com|amazonaws\.com/ },
  { name: 'ZeroSSL', test: /zerossl\.com/ },
  { name: 'SSL.com', test: /ssl\.com/ },
  { name: 'Buypass', test: /buypass\.(com|no)/ },
  { name: 'Microsoft', test: /microsoft\.com/ },
];

function ip4ToInt(ip: string): number | null {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((p[0]! << 24) >>> 0) + (p[1]! << 16) + (p[2]! << 8) + p[3]!;
}

export function inCidr(ip: string, cidr: string): boolean {
  const [base, bitsStr] = cidr.split('/');
  const a = ip4ToInt(ip);
  const b = ip4ToInt(base ?? '');
  const bits = Number(bitsStr);
  if (a === null || b === null) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return (a & mask) >>> 0 === (b & mask) >>> 0;
}

const mxHost = (mx: string) => mx.split(' ')[1] ?? mx;

export function detectProviders(input: ProviderInput): ProviderHit[] {
  const hits: ProviderHit[] = [];
  const seen = new Set<string>();
  const push = (category: ProviderCategory, name: string, evidence: string) => {
    const k = `${category}|${name}`;
    if (seen.has(k)) return;
    seen.add(k);
    hits.push({ category, name, evidence });
  };
  const scan = (values: string[], rules: Rule[], category: ProviderCategory, map: (v: string) => string = (v) => v) => {
    for (const v of values) {
      const target = map(v);
      for (const r of rules) if (r.test.test(target)) push(category, r.name, v);
    }
  };

  scan(input.ns, NS_RULES, 'DNS');
  scan(input.mx, MX_RULES, 'Gelen posta', mxHost);
  scan(input.spfIncludes, SPF_RULES, 'Giden posta');
  scan(input.cname, CNAME_RULES, 'Barındırma / CDN');
  for (const ip of input.a) for (const r of IP_RULES) if (r.cidr.some((c) => inCidr(ip, c))) push('Barındırma / CDN', r.name, ip);
  scan(input.aaaa, V6_RULES, 'Barındırma / CDN');
  scan(input.caa.filter((c) => /\sissue(wild)?\s/.test(c)), CAA_ISSUERS, 'Sertifika (CAA)');
  scan(input.txt, TXT_RULES, 'Doğrulama');
  return hits;
}

/** Tespit edilen gelen-posta sağlayıcısına göre SPF include önerisi. */
const SPF_INCLUDE_FOR: Record<string, string> = {
  'Google Workspace': 'include:_spf.google.com',
  'Microsoft 365': 'include:spf.protection.outlook.com',
  'Proton Mail': 'include:_spf.protonmail.ch',
  'Zoho Mail': 'include:zoho.com',
  'Yandex 360': 'include:_spf.yandex.net',
  Fastmail: 'include:spf.messagingengine.com',
  'iCloud Mail': 'include:icloud.com',
  'Cloudflare Email Routing': 'include:_spf.mx.cloudflare.net',
  Mailgun: 'include:mailgun.org',
};

export function suggestedSpfMechanisms(hits: ProviderHit[]): string[] {
  const out = new Set<string>();
  for (const h of hits) {
    if (h.category === 'Gelen posta' || h.category === 'Giden posta') {
      const inc = SPF_INCLUDE_FOR[h.name];
      if (inc) out.add(inc);
    }
  }
  return [...out];
}

export const CATEGORY_ORDER: ProviderCategory[] = [
  'DNS', 'Barındırma / CDN', 'Gelen posta', 'Giden posta', 'Sertifika (CAA)', 'Doğrulama',
];
