import type { BrowserAuditResult, BrowserSignal } from '../types';

const CN_TIMEZONES = new Set([
  'Asia/Shanghai',
  'Asia/Chongqing',
  'Asia/Harbin',
  'Asia/Urumqi',
  'Asia/Kashgar',
  'Asia/Hong_Kong',
  'Asia/Macau'
]);

const REGIONAL_BROWSERS = [
  'QQBrowser',
  'Quark',
  'MicroMessenger',
  'DingTalk',
  'MetaSr',
  'Sogou',
  'BIDUBrowser',
  'Baidu',
  'LBBROWSER',
  '2345Explorer',
  'UCBrowser',
  '360SE',
  '360EE'
];

export function isRunningInElectron(): boolean {
  const w = window as Window & { envguardDesktop?: { isDesktop?: boolean } };
  return Boolean(w.envguardDesktop?.isDesktop) || /\bElectron\//i.test(navigator.userAgent || '');
}

function getWebGlInfo(): { vendor: string; renderer: string } {
  try {
    const canvas = document.createElement('canvas');
    const gl = (canvas.getContext('webgl') || canvas.getContext('experimental-webgl')) as WebGLRenderingContext | null;
    if (!gl) return { vendor: 'Unavailable', renderer: 'Unavailable' };
    const dbg = gl.getExtension('WEBGL_debug_renderer_info');
    if (dbg) {
      return {
        vendor: String(gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) || 'Unknown'),
        renderer: String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || 'Unknown')
      };
    }
    return {
      vendor: String(gl.getParameter(gl.VENDOR) || 'Masked'),
      renderer: String(gl.getParameter(gl.RENDERER) || 'Masked')
    };
  } catch {
    return { vendor: 'Blocked', renderer: 'Blocked' };
  }
}

async function probeBrowserWebRtc(): Promise<{ status: 'ok' | 'warn' | 'risk'; value: string; reason: string }> {
  if (typeof RTCPeerConnection === 'undefined') {
    return { status: 'ok', value: 'RTCPeerConnection 不可用', reason: '浏览器已禁用 WebRTC 接口，不存在 WebRTC IP 泄露风险' };
  }
  return new Promise((resolve) => {
    const ips = new Set<string>();
    const mdns = new Set<string>();
    let pc: RTCPeerConnection | null = null;
    let settled = false;

    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { pc?.close(); } catch {}

      const publicIps = [...ips].filter(
        (ip) =>
          !/^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|198\.1[89]\.|fe80:|fc|fd|::1$)/i.test(
            ip
          )
      );
      if (publicIps.length > 0) {
        resolve({
          status: 'risk',
          value: `公网候选: ${publicIps.join(', ')}`,
          reason: 'WebRTC ICE 收集到公网反射 IP，若未通过扩展或策略禁用非代理 UDP，站点可直接识别真实位置'
        });
      } else if (ips.size > 0) {
        resolve({
          status: 'warn',
          value: `局域网候选: ${[...ips].join(', ')}`,
          reason: '收集到本机私有 IP 候选（未发现公网直连 IP），建议启用 disable_non_proxied_udp'
        });
      } else if (mdns.size > 0) {
        resolve({
          status: 'ok',
          value: `仅 mDNS 匿名候选 (${mdns.size} 条)`,
          reason: '浏览器使用 mDNS 隐藏了局域网 IP，且未泄漏公网反射地址'
        });
      } else {
        resolve({
          status: 'ok',
          value: '未收集到 IP 候选（无泄露）',
          reason: 'WebRTC 未返回公网或明文局域网 IP'
        });
      }
    };

    const timer = setTimeout(finish, 1800);

    try {
      pc = new RTCPeerConnection({ iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }] });
      pc.createDataChannel('envguard-probe');
      pc.onicecandidate = (ev) => {
        if (!ev.candidate) {
          finish();
          return;
        }
        const cand = ev.candidate.candidate || '';
        const parts = cand.trim().split(/\s+/);
        // SDP candidate format: candidate:<foundation> <component> <protocol> <priority> <ip> <port> typ <type> ...
        const candIp = parts.length >= 6 ? parts[4] : '';
        if (candIp && !candIp.endsWith('.local') && (/^\d{1,3}(\.\d{1,3}){3}$/.test(candIp) || candIp.includes(':'))) {
          ips.add(candIp);
        } else {
          const ipMatch = cand.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
          if (ipMatch) ips.add(ipMatch[1]);
        }
        const mdnsMatch = cand.match(/([a-f0-9-]+\.local)/i);
        if (mdnsMatch) mdns.add(mdnsMatch[1]);
      };
      pc.createOffer()
        .then((offer) => pc?.setLocalDescription(offer))
        .catch(() => finish());
    } catch {
      finish();
    }
  });
}

export async function runBrowserSignalsAudit(): Promise<BrowserAuditResult> {
  const isElectronHost = isRunningInElectron();
  const signals: BrowserSignal[] = [];

  // 1. Timezone
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Unknown';
  const offsetMin = new Date().getTimezoneOffset();
  const utcHours = -offsetMin / 60;
  const isCnTz = CN_TIMEZONES.has(tz);
  signals.push({
    id: 'timezone',
    label: '系统与浏览器时区 (Intl)',
    category: 'locale',
    value: `${tz} (UTC${utcHours >= 0 ? '+' : ''}${utcHours})`,
    status: isCnTz ? 'risk' : 'ok',
    reason: isCnTz ? '检测到中国大陆/港澳相关时区，与海外出口节点存在明显错位' : '未命中受限地区时区特征',
    feasibility: 'auto',
    guidance: '可在「本机防护与修复 → 系统时区对齐」中切换为与出口匹配的时区（例如美国洛杉矶对应 Pacific Standard Time）。',
    actionHint: 'timezone'
  });

  // 2. Browser Languages (Chinese UI alone is warn, not high-risk)
  const langs = Array.from(navigator.languages || [navigator.language]).filter(Boolean);
  const hasZhLang = langs.some((l) => /^zh\b/i.test(l));
  const primaryZh = /^zh\b/i.test(navigator.language || '');
  signals.push({
    id: 'languages',
    label: '浏览器语言列表 (navigator.languages)',
    category: 'locale',
    value: langs.join(', ') || 'Unknown',
    status: primaryZh ? 'warn' : 'ok',
    reason: primaryZh
      ? '首选语言为中文 (zh)；单靠语言通常不构成风控主因，但与英文地区出口不一致'
      : hasZhLang
        ? '首选语言非中文（备选含中文），基本正常'
        : '语言列表为非中文区域配置',
    feasibility: 'auto',
    guidance: '如需与出口地区完全一致，可在独立浏览器 Profile 中设置英文 (--lang=en-US)。',
    actionHint: 'browser'
  });

  // 3. Intl Default Locale
  const intlLocale = Intl.DateTimeFormat().resolvedOptions().locale || 'Unknown';
  const intlZh = /^zh\b/i.test(intlLocale);
  signals.push({
    id: 'intl-locale',
    label: 'Intl 默认区域设置',
    category: 'locale',
    value: intlLocale,
    status: intlZh ? 'warn' : 'ok',
    reason: intlZh ? 'Intl 默认格式化区域为中文 locale，通常随浏览器语言参数联动' : 'Intl 区域设置与非中文环境一致',
    feasibility: 'auto',
    guidance: '在英文界面浏览器或受管隔离浏览器 (--lang=en-US) 中会自动变为 en-US。',
    actionHint: 'browser'
  });

  // 4. WebRTC Leak Probe
  const rtc = await probeBrowserWebRtc();
  signals.push({
    id: 'webrtc',
    label: '浏览器 WebRTC IP 泄露探测',
    category: 'network',
    value: rtc.value,
    status: rtc.status,
    reason: isElectronHost && rtc.status === 'risk'
      ? `${rtc.reason}（注意：此处测的是桌面端内置窗口，不含你日常浏览器的 WebRTC 扩展）`
      : rtc.reason,
    feasibility: 'auto',
    guidance: '在日常浏览器安装 WebRTC Control 扩展，或使用「受管隔离浏览器」（自动注入 --force-webrtc-ip-handling-policy=disable_non_proxied_udp）。',
    actionHint: 'browser'
  });

  // 5. Regional Browser UA / Brands
  const ua = navigator.userAgent || '';
  const brands = (navigator as Navigator & { userAgentData?: { brands?: Array<{ brand: string; version: string }> } }).userAgentData?.brands || [];
  const brandText = `${ua} ${brands.map((b) => b.brand).join(' ')}`;
  const matchedBrowser = REGIONAL_BROWSERS.filter((k) => brandText.toLowerCase().includes(k.toLowerCase()));
  signals.push({
    id: 'regional-browser',
    label: '浏览器品牌 / UA 特征',
    category: 'fingerprint',
    value: matchedBrowser.length > 0
      ? `命中: ${matchedBrowser.join(', ')}`
      : isElectronHost
        ? 'Electron 桌面内置窗口'
        : (brands.map((b) => b.brand).filter((b) => !/Not/.test(b)).join(' / ') || '标准 Chromium/Gecko/WebKit'),
    status: matchedBrowser.length > 0 ? 'risk' : 'ok',
    reason: matchedBrowser.length > 0 ? '检测到国产定制内核/内置浏览器标识，建议改用标准 Chrome/Edge/Brave' : '使用常规主流浏览器内核',
    feasibility: 'auto',
    guidance: '推荐使用官方 Chrome / Edge / Brave 访问 AI 站点。',
    actionHint: 'browser'
  });

  // 6. Automation / WebDriver Flag
  const isWebdriver = Boolean(navigator.webdriver);
  signals.push({
    id: 'webdriver',
    label: '自动化控制标记 (navigator.webdriver)',
    category: 'runtime',
    value: isWebdriver ? 'true (自动化特征激活)' : 'false',
    status: isWebdriver ? 'risk' : 'ok',
    reason: isWebdriver ? '当前页面处于 WebDriver/Playwright/CDP 自动化控制下，极易触发 Cloudflare 与风控拦截' : '正常人工浏览器上下文',
    feasibility: 'manual',
    guidance: '访问 AI 官网账号与支付页面时，请使用真实人工打开的浏览器窗口。'
  });

  // 7. WebGL Hardware Renderer
  const gl = getWebGlInfo();
  const isSoftwareGl = /swiftshader|llvmpipe|mesa offscreen|basic render/i.test(gl.renderer);
  signals.push({
    id: 'webgl',
    label: 'WebGL 图形渲染器',
    category: 'fingerprint',
    value: `${gl.renderer}`,
    status: isSoftwareGl ? 'warn' : 'ok',
    reason: isSoftwareGl ? '检测到软件渲染器（常见于虚拟化/禁用硬件加速），可能增加人机质询频率' : `正常硬件渲染器 (${gl.vendor})`,
    feasibility: 'info',
    guidance: '在真实桌面环境保持浏览器硬件加速开启即可。'
  });

  const riskCount = signals.filter((s) => s.status === 'risk').length;
  const warnCount = signals.filter((s) => s.status === 'warn').length;
  const okCount = signals.filter((s) => s.status === 'ok').length;

  return {
    isElectronHost,
    riskCount,
    warnCount,
    okCount,
    signals,
    sampledAt: new Date().toISOString()
  };
}
