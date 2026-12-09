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

export const COUNTRY_TO_WINDOWS_GEOID = {
  US: { geoId: 244, label: '美国 (United States · GeoID 244)' },
  GB: { geoId: 242, label: '英国 (United Kingdom · GeoID 242)' },
  DE: { geoId: 94, label: '德国 (Germany · GeoID 94)' },
  NL: { geoId: 176, label: '荷兰 (Netherlands · GeoID 176)' },
  FR: { geoId: 84, label: '法国 (France · GeoID 84)' },
  JP: { geoId: 122, label: '日本 (Japan · GeoID 122)' },
  SG: { geoId: 215, label: '新加坡 (Singapore · GeoID 215)' },
  KR: { geoId: 134, label: '韩国 (South Korea · GeoID 134)' },
  CA: { geoId: 39, label: '加拿大 (Canada · GeoID 39)' },
  AU: { geoId: 12, label: '澳大利亚 (Australia · GeoID 12)' },
  TW: { geoId: 237, label: '台湾 (Taiwan · GeoID 237)' },
  NZ: { geoId: 183, label: '新西兰 (New Zealand · GeoID 183)' },
  CN: { geoId: 45, label: '中国 (China · GeoID 45)' }
};

export function suggestWindowsGeoId(countryCode = '') {
  const code = (countryCode || '').toUpperCase();
  return COUNTRY_TO_WINDOWS_GEOID[code]?.geoId || 244;
}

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

export async function fetchFastExitTrace(proxyUrl = '', options = {}) {
  return fetchCfTrace('https://www.cloudflare.com/cdn-cgi/trace', proxyUrl, options);
}

async function fetchCfTrace(url, proxyUrl, options = {}) {
  const res = await httpsRequestViaOptionalProxy(url, proxyUrl, 4000, 'GET', options);
  if (!res.ok || !res.body) return { ok: false, ip: '', loc: '', colo: '', error: res.error || '', latencyMs: res.latencyMs };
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
    error: '',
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

const GEO_CACHE_TTL_MS = 15 * 60 * 1000;
const geoIpCache = new Map();

export function clearGeoIpCache() {
  geoIpCache.clear();
}

export function getCachedGeoIp(ip = '', nowMs = Date.now()) {
  if (!ip) return null;
  const hit = geoIpCache.get(ip);
  if (!hit) return null;
  if (nowMs - hit.cachedAt > GEO_CACHE_TTL_MS) {
    geoIpCache.delete(ip);
    return null;
  }
  return hit;
}

export function setCachedGeoIp(ip, parsed, meta, nowMs = Date.now()) {
  if (!ip || !parsed) return;
  geoIpCache.set(ip, { parsed, meta, cachedAt: nowMs });
  if (geoIpCache.size > 64) {
    const oldestKey = geoIpCache.keys().next().value;
    if (oldestKey) geoIpCache.delete(oldestKey);
  }
}

export async function fetchExitIpInfo(proxyUrl = '', options = {}) {
  const reqOptions = { allowDirect: options.allowDirect !== false };
  const skipAiViewpoints = Boolean(options.skipAiViewpoints);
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
          latitude: typeof j.latitude === 'number' ? j.latitude : null,
          longitude: typeof j.longitude === 'number' ? j.longitude : null,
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
          latitude: typeof j.latitude === 'number' ? j.latitude : null,
          longitude: typeof j.longitude === 'number' ? j.longitude : null,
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
        const locParts = typeof j.loc === 'string' ? j.loc.split(',').map(Number) : [];
        return {
          ip: j.ip || '',
          country: j.country || '',
          countryCode: (j.country || '').toUpperCase(),
          region: j.region || '',
          city: j.city || '',
          timezone: j.timezone || '',
          latitude: Number.isFinite(locParts[0]) ? locParts[0] : null,
          longitude: Number.isFinite(locParts[1]) ? locParts[1] : null,
          asn: (j.org || '').split(' ')[0] || '',
          org: j.org || ''
        };
      }
    }
  ];

  // Kick off multi-viewpoint Cloudflare/Claude/OpenAI trace checks in parallel
  const cfTracePromise = fetchCfTrace('https://www.cloudflare.com/cdn-cgi/trace', proxyUrl, reqOptions);
  const aiTracesPromise = Promise.all([
    skipAiViewpoints
      ? Promise.resolve({ ok: false, ip: '', loc: '', colo: '', error: 'HOSTS_LOCKED_SKIPPED', latencyMs: 0 })
      : fetchCfTrace('https://claude.ai/cdn-cgi/trace', proxyUrl, reqOptions),
    skipAiViewpoints
      ? Promise.resolve({ ok: false, ip: '', loc: '', colo: '', error: 'HOSTS_LOCKED_SKIPPED', latencyMs: 0 })
      : fetchCfTrace('https://chatgpt.com/cdn-cgi/trace', proxyUrl, reqOptions)
  ]);

  const errors = [];
  let primary = null;
  let primaryMeta = { source: 'none', via: proxyUrl || 'direct', latencyMs: 0 };

  // Fast path: if Cloudflare trace returns an IP already in the 15-min geo cache, skip hitting 3rd-party geo APIs!
  const cfTrace = await cfTracePromise;
  const cachedHit = cfTrace.ok && cfTrace.ip && !options.bypassCache ? getCachedGeoIp(cfTrace.ip) : null;
  if (cachedHit) {
    primary = cachedHit.parsed;
    primaryMeta = {
      ...cachedHit.meta,
      source: `${cachedHit.meta.source} (cache)`,
      latencyMs: cfTrace.latencyMs
    };
  } else {
    // Race all 3 geo providers concurrently instead of sequential 5s+5s+5s stalls
    const raceTasks = providers.map(async (p) => {
      const res = await httpsRequestViaOptionalProxy(p.url, proxyUrl, 4500, 'GET', reqOptions);
      if (!res.ok || res.statusCode < 200 || res.statusCode >= 300) {
        const msg = `${p.name}: ${res.error || `HTTP ${res.statusCode}`}`;
        errors.push(msg);
        throw new Error(msg);
      }
      const json = JSON.parse(res.body);
      const parsed = p.parse(json);
      if (!parsed || !parsed.ip) {
        const msg = `${p.name}: 返回无有效 IP`;
        errors.push(msg);
        throw new Error(msg);
      }
      return { parsed, meta: { source: p.name, via: res.via, latencyMs: res.latencyMs } };
    });
    try {
      const winner = await Promise.any(raceTasks);
      primary = winner.parsed;
      primaryMeta = winner.meta;
      setCachedGeoIp(primary.ip, primary, primaryMeta);
    } catch {
      // all geo providers failed; fall back to cfTrace below
    }
  }

  const [claudeTrace, openaiTrace] = await aiTracesPromise;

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
    // Only use coarse offline CN prefix heuristics when the geo provider didn't return a countryCode
    const restricted = primary.countryCode
      ? RESTRICTED_COUNTRIES.has(primary.countryCode)
      : isOfflineCnCandidate(primary.ip);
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
      suggestedGeoId: suggestWindowsGeoId(primary.countryCode),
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

function normalizeStringList(list, upper = false) {
  if (!Array.isArray(list)) return [];
  return [...new Set(list.map((v) => String(v || '').trim()).filter(Boolean).map((v) => (upper ? v.toUpperCase() : v)))];
}

/**
 * Evaluate independent per-platform allowlists (Claude / OpenAI / Gemini).
 * Each platform uses its dedicated viewpoint when available (falling back to primary exit).
 */
export function evaluatePlatformPolicies(exitInfo, platformPolicies = {}, activePlatforms = ['claude', 'openai', 'gemini'], options = {}) {
  const failClosedRestricted = options.failClosedRestricted !== false;
  const checkViewpoints = options.checkViewpoints !== false;
  const results = {};
  const violatedPlatforms = [];
  let anyEnabled = false;
  let worstSeverity = 'none';

  const vpMap = new Map();
  if (checkViewpoints && Array.isArray(exitInfo?.viewpoints)) {
    for (const vp of exitInfo.viewpoints) {
      if (vp && vp.id && vp.ok) vpMap.set(vp.id, vp);
    }
  }

  for (const platform of activePlatforms) {
    const policy = platformPolicies?.[platform];
    if (!policy || !policy.enabled) continue;
    anyEnabled = true;

    const dedicatedVp = platform === 'claude' ? vpMap.get('claude') : platform === 'openai' ? vpMap.get('openai') : vpMap.get('cloudflare');
    const actualIp = dedicatedVp?.ip || exitInfo?.ip || '';
    const actualCountry = (dedicatedVp?.loc || exitInfo?.countryCode || '').toUpperCase();
    const allowedCountries = normalizeStringList(policy.allowedCountries, true);
    const allowedIps = normalizeStringList(policy.allowedIps, false);

    // Fail-closed: if policy is enabled but both allowlists are empty, do NOT pass!
    if (allowedCountries.length === 0 && allowedIps.length === 0) {
      violatedPlatforms.push(platform);
      if (worstSeverity === 'none') worstSeverity = 'drift';
      results[platform] = {
        platform,
        status: 'violated',
        severity: 'drift',
        actualCountry,
        actualIp,
        reason: `${platform} 已启用独立白名单但未配置任何允许国家或 IP（Fail-Closed）`
      };
      continue;
    }

    // Restricted region always takes precedence (use offline CN prefix only when country is unknown)
    if (
      failClosedRestricted &&
      ((actualCountry && RESTRICTED_COUNTRIES.has(actualCountry)) || (!actualCountry && actualIp && isOfflineCnCandidate(actualIp)))
    ) {
      violatedPlatforms.push(platform);
      worstSeverity = 'restricted';
      results[platform] = {
        platform,
        status: 'violated',
        severity: 'restricted',
        actualCountry,
        actualIp,
        reason: `${platform} 出口落入受限区域 (${actualCountry || actualIp})`
      };
      continue;
    }

    const countryMatch = allowedCountries.length === 0 || (actualCountry && allowedCountries.includes(actualCountry));
    const ipMatch = allowedIps.length === 0 || (actualIp && allowedIps.includes(actualIp));

    if (!countryMatch || !ipMatch) {
      violatedPlatforms.push(platform);
      if (worstSeverity === 'none') worstSeverity = 'drift';
      const parts = [];
      if (!countryMatch) parts.push(`国家允许 [${allowedCountries.join(',')}]，实际 ${actualCountry || '未知'}`);
      if (!ipMatch) parts.push(`IP 允许 [${allowedIps.join(',')}]，实际 ${actualIp || '未知'}`);
      results[platform] = {
        platform,
        status: 'violated',
        severity: 'drift',
        actualCountry,
        actualIp,
        reason: `${platform} 偏离独立白名单：${parts.join('；')}`
      };
    } else {
      results[platform] = {
        platform,
        status: 'ok',
        severity: 'none',
        actualCountry,
        actualIp,
        reason: `${platform} 符合独立白名单 (${actualCountry || '--'})`
      };
    }
  }

  return {
    evaluated: anyEnabled,
    anyViolated: violatedPlatforms.length > 0,
    severity: worstSeverity,
    violatedPlatforms,
    results
  };
}

export function evaluateDrift(exitInfo, anchor, options = {}) {
  const failClosedRestricted = options.failClosedRestricted !== false;
  const checkViewpoints = options.checkViewpoints !== false;
  const platformPolicies = options.platformPolicies || null;
  const activePlatforms = Array.isArray(options.activePlatforms) && options.activePlatforms.length > 0
    ? options.activePlatforms
    : ['claude', 'openai', 'gemini'];

  if (!exitInfo || !exitInfo.ok) {
    return {
      drifted: false,
      status: 'unverified',
      severity: 'none',
      violatedPlatforms: [],
      platformResults: {},
      reason: '出口探测未响应或超时（unverified，不误触发熔断）'
    };
  }

  // 0. Per-platform allowlist evaluation (independent per target)
  const perPlatform = platformPolicies
    ? evaluatePlatformPolicies(exitInfo, platformPolicies, activePlatforms, { failClosedRestricted, checkViewpoints })
    : { evaluated: false, anyViolated: false, severity: 'none', violatedPlatforms: [], results: {} };

  // 1. Fail-Closed Restricted Country Guard (applies even when anchor.mode === 'off')
  if (failClosedRestricted) {
    const primaryCode = (exitInfo.countryCode || '').toUpperCase();
    const primaryRestricted =
      Boolean(exitInfo.restricted) ||
      (primaryCode ? RESTRICTED_COUNTRIES.has(primaryCode) : isOfflineCnCandidate(exitInfo.ip));

    if (primaryRestricted) {
      const code = exitInfo.countryCode || 'CN';
      return {
        drifted: true,
        status: 'violated',
        severity: 'restricted',
        violatedPlatforms: activePlatforms,
        platformResults: perPlatform.results,
        reason: `出口落入受限区域 (${code})，触发 Fail-Closed 兜底防护`,
        expected: '非受限地区',
        actual: code
      };
    }

    if (checkViewpoints && Array.isArray(exitInfo.viewpoints)) {
      for (const vp of exitInfo.viewpoints) {
        if (!vp || !vp.ok || vp.id === 'primary') continue;
        const vpLoc = (vp.loc || '').toUpperCase();
        if ((vpLoc && RESTRICTED_COUNTRIES.has(vpLoc)) || (!vpLoc && vp.ip && isOfflineCnCandidate(vp.ip))) {
          const targetPlatforms = vp.id === 'claude' ? ['claude'] : vp.id === 'openai' ? ['openai'] : activePlatforms;
          return {
            drifted: true,
            status: 'violated',
            severity: 'restricted',
            violatedPlatforms: targetPlatforms,
            platformResults: perPlatform.results,
            reason: `多视角分流风险：${vp.label} 出口落入受限区域 (${vpLoc || vp.ip})`,
            expected: '非受限地区',
            actual: `${vp.id}:${vpLoc || vp.ip}`
          };
        }
      }
    }
  }

  // 1.5 If any enabled per-platform policy was violated, return surgical platform list
  if (perPlatform.anyViolated) {
    const reasons = perPlatform.violatedPlatforms.map((p) => perPlatform.results[p]?.reason).filter(Boolean);
    return {
      drifted: true,
      status: 'violated',
      severity: perPlatform.severity,
      violatedPlatforms: perPlatform.violatedPlatforms,
      platformResults: perPlatform.results,
      reason: reasons.join('；'),
      expected: '分平台白名单',
      actual: perPlatform.violatedPlatforms.join(',')
    };
  }

  // 2. Anchor Matching (Primary + Multi-Viewpoint AI checks)
  if (!anchor || anchor.mode === 'off') {
    return { drifted: false, status: 'ok', severity: 'none', violatedPlatforms: [], platformResults: perPlatform.results, reason: '' };
  }

  if (anchor.mode === 'country' && anchor.countryCode && exitInfo.countryCode !== anchor.countryCode) {
    return {
      drifted: true,
      status: 'violated',
      severity: 'drift',
      violatedPlatforms: activePlatforms,
      platformResults: perPlatform.results,
      reason: `出口国家漂移：锚定 ${anchor.countryCode} → 当前 ${exitInfo.countryCode}`,
      expected: anchor.countryCode,
      actual: exitInfo.countryCode
    };
  }
  if (anchor.mode === 'region' && anchor.region && (exitInfo.countryCode !== anchor.countryCode || exitInfo.region !== anchor.region)) {
    return {
      drifted: true,
      status: 'violated',
      severity: 'drift',
      violatedPlatforms: activePlatforms,
      platformResults: perPlatform.results,
      reason: `出口地区漂移：锚定 ${anchor.countryCode}/${anchor.region} → 当前 ${exitInfo.countryCode}/${exitInfo.region}`,
      expected: `${anchor.countryCode}/${anchor.region}`,
      actual: `${exitInfo.countryCode}/${exitInfo.region}`
    };
  }
  if (anchor.mode === 'city' && anchor.city && (exitInfo.countryCode !== anchor.countryCode || exitInfo.city !== anchor.city)) {
    return {
      drifted: true,
      status: 'violated',
      severity: 'drift',
      violatedPlatforms: activePlatforms,
      platformResults: perPlatform.results,
      reason: `出口城市漂移：锚定 ${anchor.countryCode}/${anchor.city} → 当前 ${exitInfo.countryCode}/${exitInfo.city}`,
      expected: `${anchor.countryCode}/${anchor.city}`,
      actual: `${exitInfo.countryCode}/${exitInfo.city}`
    };
  }
  if (anchor.mode === 'ip' && anchor.ip && exitInfo.ip !== anchor.ip) {
    return {
      drifted: true,
      status: 'violated',
      severity: 'drift',
      violatedPlatforms: activePlatforms,
      platformResults: perPlatform.results,
      reason: `出口 IPv4 漂移：锚定 ${anchor.ip} → 当前 ${exitInfo.ip}`,
      expected: anchor.ip,
      actual: exitInfo.ip
    };
  }

  if (checkViewpoints && Array.isArray(exitInfo.viewpoints)) {
    for (const vp of exitInfo.viewpoints) {
      if (!vp || !vp.ok || (vp.id !== 'claude' && vp.id !== 'openai')) continue;
      // Skip global check for platforms that already passed their own dedicated override policy
      if (perPlatform.results[vp.id]?.status === 'ok') continue;
      const vpLoc = (vp.loc || '').toUpperCase();
      if (anchor.mode === 'country' && anchor.countryCode && vpLoc && vpLoc !== anchor.countryCode) {
        return {
          drifted: true,
          status: 'violated',
          severity: 'drift',
          violatedPlatforms: [vp.id],
          platformResults: perPlatform.results,
          reason: `${vp.label} 多视角出口国家漂移：锚定 ${anchor.countryCode} → 实际 ${vpLoc}`,
          expected: anchor.countryCode,
          actual: `${vp.id}:${vpLoc}`
        };
      }
      if (anchor.mode === 'ip' && anchor.ip && vp.ip && vp.ip !== anchor.ip) {
        return {
          drifted: true,
          status: 'violated',
          severity: 'drift',
          violatedPlatforms: [vp.id],
          platformResults: perPlatform.results,
          reason: `${vp.label} 多视角出口 IP 漂移：锚定 ${anchor.ip} → 实际 ${vp.ip}`,
          expected: anchor.ip,
          actual: `${vp.id}:${vp.ip}`
        };
      }
    }
  }

  return { drifted: false, status: 'ok', severity: 'none', violatedPlatforms: [], platformResults: perPlatform.results, reason: '' };
}
