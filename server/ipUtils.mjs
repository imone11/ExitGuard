const CN_PREFIXES_OFFLINE = [
  /^1\.0\.[12389]\./, /^14\./, /^27\./, /^36\./, /^39\./, /^42\./, /^49\./,
  /^58\./, /^59\./, /^60\./, /^61\./, /^101\./, /^106\./, /^110\./, /^111\./,
  /^112\./, /^113\./, /^114\./, /^115\./, /^116\./, /^117\./, /^118\./, /^119\./,
  /^120\./, /^121\./, /^122\./, /^123\./, /^124\./, /^125\./, /^180\./, /^182\./,
  /^183\./, /^202\.9[6-9]\./, /^218\./, /^219\./, /^220\./, /^221\./, /^222\./, /^223\./
];

export function isOfflineCnCandidate(ip = '') {
  return CN_PREFIXES_OFFLINE.some((re) => re.test(ip));
}

export function isFakeIp(ip = '') {
  return /^198\.1[89]\./.test(String(ip || '').trim());
}

export function isPublicRoutableIp(ip = '') {
  if (!ip || typeof ip !== 'string') return false;
  const trimmed = ip.trim().split('%')[0];
  if (!trimmed) return false;
  // IPv4 private / loopback / link-local / CGNAT (100.64.0.0/10) / FakeIP benchmark (198.18.0.0/15) / multicast & reserved (224+)
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(trimmed)) {
    const octets = trimmed.split('.').map(Number);
    if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT / Tailscale
    if (a === 198 && (b === 18 || b === 19)) return false; // RFC 2544 / Clash & sing-box FakeIP
    if (a >= 224) return false; // Multicast & Reserved
    return true;
  }
  // IPv6 non-global ranges (loopback, link-local fe80::/10, ULA fc00::/7, multicast ff00::/8, Teredo/documentation 2001:db8::)
  if (/^(::|::1|fe[89ab][0-9a-f]*:|fc|fd|ff|2001:db8:)/i.test(trimmed)) return false;
  return trimmed.includes(':');
}
