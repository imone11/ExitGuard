import { httpsRequestViaOptionalProxy, isOfflineCnCandidate } from './probes.mjs';

export { isOfflineCnCandidate };
export const RESTRICTED_COUNTRIES = new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'KP', 'IR', 'SY', 'CU']);

const DATACENTER_KEYWORDS = /(amazon|aws|google cloud|microsoft|azure|digitalocean|linode|akamai|vultr|hetzner|ovh|oracle|alibaba|aliyun|tencent|huawei|choopa|datacamp|m247|leaseweb|hostinger|contabo|zenlayer|cloudflare|fastly|ntt|cogent|he\.net|hurricane|quadranet|psychz|sharktech|racknerd|bwh|bandwagon|dmit)/i;

const IANA_TO_WINDOWS_TZ = {
  'America/Los_Angeles': 'Pacific Standard Time',
  'America/Denver': 'Mountain Standard Time',
  'America/Chicago': 'Central Standard Time',
  'America/New_York': 'Eastern Standard Time',
  'America/Toronto': 'Eastern Standard Time',
  'America/Vancouver': 'Pacific Standard Time',
  'Europe/London': 'GMT Standard Time',
  'Europe/Berlin': 'W. Europe Standard Time',
  'Europe/Frankfurt': 'W. Europe Standard Time',
  'Europe/Amsterdam': 'W. Europe Standard Time',
  'Europe/Paris': 'Romance Standard Time',
  'Asia/Tokyo': 'Tokyo Standard Time',
  'Asia/Seoul': 'Korea Standard Time',
  'Asia/Singapore': 'Singapore Standard Time',
  'Asia/Taipei': 'Taipei Standard Time',
  'Asia/Shanghai': 'China Standard Time',
  'Australia/Sydney': 'AUS Eastern Standard Time',
  'Pacific/Auckland': 'New Zealand Standard Time'
};

export function suggestWindowsTimezone(ianaTimezone = '') {
  return IANA_TO_WINDOWS_TZ[ianaTimezone] || 'Pacific Standard Time';
}

export function maskIp(ip = '') {
  if (!ip) return '';
  if (ip.includes('.')) {
    const parts = ip.split('.');
    if (parts.length === 4) return `${parts[0]}.${parts[1]}.*.*`;
  }
  return ip.slice(0, 6) + '***';
}

export async function fetchFastExitTrace(proxyUrl = '') {
  return fetchCfTrace('https://www.cloudflare.com/cdn-cgi/trace', proxyUrl);
}

async function fetchCfTrace(url, proxyUrl) {
  const res = await httpsRequestViaOptionalProxy(url, proxyUrl, 4000, 'GET');
  if (!res.ok || !res.body) return { ok: false, ip: '', loc: '', colo: '', latencyMs: res.latencyMs };
  const map = {};
  for (const line of res.body.split(/\r?\n/)) {
    const idx = line.indexOf('=');
    if (idx > 0) map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return {
    ok: Boolean(map.ip),
    ip: map.ip || '',
    loc: (map.loc || '').toUpperCase(),
    colo: map.colo || '',
    latencyMs: res.latencyMs
  };
}

export function detectExitSplit(viewpoints = []) {
  const uniqueIps = new Set(
    (viewpoints || [])
      .filter((v) => v.ok && v.ip)
      .map((v) => v.ip)
  );
  return {
    splitDetected: uniqueIps.size > 1,
    uniqueIps: [...uniqueIps]
  };
}

export async function fetchExitIpInfo(proxyUrl = '') {
  const providers = [
    {
      name: 'ipwho.is',
      url: 'https://ipwho.is/',
      parse: (j) => {
        if (j.success === false) return null;
        return {
          ip: j.ip || '',
          country: j.country || '',
          countryCode: (j.country_code || '').toUpperCase(),
          region: j.region || '',
          city: j.city || '',
          timezone: j.timezone?.id || '',
          asn: j.connection?.asn ? `AS${j.connection.asn}` : '',
          org: j.connection?.org || j.connection?.isp || ''
        };
      }
    },
    {
      name: 'ipapi.co',
      url: 'https://ipapi.co/json/',
      parse: (j) => {
        if (j.error) return null;
        return {
          ip: j.ip || '',
          country: j.country_name || '',
          countryCode: (j.country_code || '').toUpperCase(),
          region: j.region || '',
          city: j.city || '',
          timezone: j.timezone || '',
          asn: j.asn || '',
          org: j.org || ''
        };
      }
    },
    {
      name: 'ipinfo.io',
      url: 'https://ipinfo.io/json',
      parse: (j) => {
        if (!j.ip) return null;
        return {
          ip: j.ip || '',
          country: j.country || '',
          countryCode: (j.country || '').toUpperCase(),
          region: j.region || '',
          city: j.city || '',
          timezone: j.timezone || '',
          asn: (j.org || '').split(' ')[0] || '',
          org: j.org || ''
        };
      }
    }
  ];

  // Kick off multi-viewpoint Cloudflare/Claude/OpenAI trace checks in parallel
  const tracePromise = Promise.all([
    fetchCfTrace('https://www.cloudflare.com/cdn-cgi/trace', proxyUrl),
    fetchCfTrace('https://claude.ai/cdn-cgi/trace', proxyUrl),
    fetchCfTrace('https://chatgpt.com/cdn-cgi/trace', proxyUrl)
  ]);

  const errors = [];
  let primary = null;
  let primaryMeta = { source: 'none', via: proxyUrl || 'direct', latencyMs: 0 };

  for (const p of providers) {
    const res = await httpsRequestViaOptionalProxy(p.url, proxyUrl, 5000, 'GET');
    if (!res.ok || res.statusCode < 200 || res.statusCode >= 300) {
      errors.push(`${p.name}: ${res.error || `HTTP ${res.statusCode}`}`);
      continue;
    }
    try {
      const json = JSON.parse(res.body);
      const parsed = p.parse(json);
      if (parsed && parsed.ip) {
        primary = parsed;
        primaryMeta = { source: p.name, via: res.via, latencyMs: res.latencyMs };
        break;
      }
    } catch {
      errors.push(`${p.name}: JSON 解析失败`);
    }
  }

  const [cfTrace, claudeTrace, openaiTrace] = await tracePromise;

  if (!primary && cfTrace.ok) {
    primary = {
      ip: cfTrace.ip,
      country: cfTrace.loc,
      countryCode: cfTrace.loc,
      region: '',
      city: '',
      timezone: '',
      asn: '',
      org: ''
    };
    primaryMeta = { source: 'cloudflare-trace', via: proxyUrl || 'direct', latencyMs: cfTrace.latencyMs };
  }

  if (primary && primary.ip) {
    const restricted = RESTRICTED_COUNTRIES.has(primary.countryCode) || isOfflineCnCandidate(primary.ip);
    const datacenterHint = DATACENTER_KEYWORDS.test(primary.org);

    const viewpoints = [
      { id: 'primary', label: '主出口 IPv4', ok: true, ip: primary.ip, loc: primary.countryCode, detail: primary.org || primaryMeta.source },
      { id: 'cloudflare', label: 'Cloudflare 出口', ok: cfTrace.ok, ip: cfTrace.ip, loc: cfTrace.loc, detail: cfTrace.colo ? `节点 ${cfTrace.colo}` : '未响应' },
      { id: 'claude', label: 'Claude AI 出口', ok: claudeTrace.ok, ip: claudeTrace.ip, loc: claudeTrace.loc, detail: claudeTrace.colo ? `节点 ${claudeTrace.colo}` : '未响应' },
      { id: 'openai', label: 'ChatGPT 出口', ok: openaiTrace.ok, ip: openaiTrace.ip, loc: openaiTrace.loc, detail: openaiTrace.colo ? `节点 ${openaiTrace.colo}` : '未响应' }
    ];

    const { splitDetected } = detectExitSplit(viewpoints);

    return {
      ok: true,
      ...primary,
      restricted,
      datacenterHint,
      splitDetected,
      viewpoints,
      suggestedWindowsTz: suggestWindowsTimezone(primary.timezone),
      source: primaryMeta.source,
      via: primaryMeta.via,
      latencyMs: primaryMeta.latencyMs,
      fetchedAt: new Date().toISOString(),
      riskLevel: restricted ? 'risk' : splitDetected ? 'warn' : 'ok',
      assessment: restricted
        ? `出口位于受限区域 (${primary.countryCode || 'CN'})，Claude / OpenAI / Gemini 均可能触发拦截或封控！`
        : splitDetected
          ? `检测到多视角出口 IP 不一致（存在分流分裂），建议检查代理规则将 AI 域名固定到同一节点。`
          : `出口地区可用 (${primary.countryCode} ${primary.city || primary.region || ''}${primary.org ? ` · ${primary.org}` : ''})，多视角出口一致`
    };
  }

  return {
    ok: false,
    ip: '',
    country: '',
    countryCode: '',
    region: '',
    city: '',
    timezone: '',
    asn: '',
    org: '',
    restricted: false,
    datacenterHint: false,
    splitDetected: false,
    viewpoints: [],
    suggestedWindowsTz: '',
    source: 'none',
    via: proxyUrl || 'direct',
    latencyMs: 0,
    fetchedAt: new Date().toISOString(),
    riskLevel: 'untested',
    assessment: `无法获取公网出口信息（离线或所有查询源超时）：${errors.join('；')}`
  };
}

export function evaluateDrift(exitInfo, anchor) {
  if (!anchor || anchor.mode === 'off' || !exitInfo || !exitInfo.ok) {
    return { drifted: false, reason: '' };
  }
  if (anchor.mode === 'country' && anchor.countryCode && exitInfo.countryCode !== anchor.countryCode) {
    return {
      drifted: true,
      reason: `出口国家漂移：锚定 ${anchor.countryCode} → 当前 ${exitInfo.countryCode}`,
      expected: anchor.countryCode,
      actual: exitInfo.countryCode
    };
  }
  if (anchor.mode === 'region' && anchor.region && (exitInfo.countryCode !== anchor.countryCode || exitInfo.region !== anchor.region)) {
    return {
      drifted: true,
      reason: `出口地区漂移：锚定 ${anchor.countryCode}/${anchor.region} → 当前 ${exitInfo.countryCode}/${exitInfo.region}`,
      expected: `${anchor.countryCode}/${anchor.region}`,
      actual: `${exitInfo.countryCode}/${exitInfo.region}`
    };
  }
  if (anchor.mode === 'city' && anchor.city && (exitInfo.countryCode !== anchor.countryCode || exitInfo.city !== anchor.city)) {
    return {
      drifted: true,
      reason: `出口城市漂移：锚定 ${anchor.countryCode}/${anchor.city} → 当前 ${exitInfo.countryCode}/${exitInfo.city}`,
      expected: `${anchor.countryCode}/${anchor.city}`,
      actual: `${exitInfo.countryCode}/${exitInfo.city}`
    };
  }
  if (anchor.mode === 'ip' && anchor.ip && exitInfo.ip !== anchor.ip) {
    return {
      drifted: true,
      reason: `出口 IPv4 漂移：锚定 ${anchor.ip} → 当前 ${exitInfo.ip}`,
      expected: anchor.ip,
      actual: exitInfo.ip
    };
  }
  return { drifted: false, reason: '' };
}
