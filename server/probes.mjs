import os from 'node:os';
import net from 'node:net';
import dgram from 'node:dgram';
import dns from 'node:dns';
import tls from 'node:tls';
import https from 'node:https';
import http from 'node:http';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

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

const TUN_KEYWORDS = /(tun|wintun|clash|flclash|mihomo|sing-box|singbox|meta|wireguard|utun|nekobox|shadowrocket|v2ray|nekoray|surge)/i;

const COMMON_PROXY_PORTS = [
  { port: 7890, hint: 'Clash / Mihomo 混合端口' },
  { port: 7891, hint: 'Clash SOCKS5 端口' },
  { port: 7897, hint: 'Clash Verge Rev / FlClash 混合端口' },
  { port: 7898, hint: 'FlClash / Clash 备用端口' },
  { port: 1080, hint: '通用 SOCKS5 代理端口' },
  { port: 10808, hint: 'v2rayN SOCKS 端口' },
  { port: 10809, hint: 'v2rayN HTTP 端口' },
  { port: 20171, hint: 'v2rayA / Sing-box 端口' },
  { port: 2080, hint: 'Nekoray / Sing-box 端口' },
  { port: 9090, hint: 'Clash External Controller API' },
  { port: 9097, hint: 'Clash Verge Controller API' }
];

export const PLATFORM_ENDPOINTS = {
  claude: [
    { id: 'claude-web', platform: 'claude', label: 'Claude Web', host: 'claude.ai', path: '/' },
    { id: 'claude-api', platform: 'claude', label: 'Anthropic API', host: 'api.anthropic.com', path: '/v1/messages' }
  ],
  openai: [
    { id: 'chatgpt-web', platform: 'openai', label: 'ChatGPT Web', host: 'chatgpt.com', path: '/' },
    { id: 'openai-api', platform: 'openai', label: 'OpenAI API', host: 'api.openai.com', path: '/v1/models' }
  ],
  gemini: [
    { id: 'gemini-web', platform: 'gemini', label: 'Gemini Web', host: 'gemini.google.com', path: '/' },
    { id: 'gemini-api', platform: 'gemini', label: 'Gemini API', host: 'generativelanguage.googleapis.com', path: '/' }
  ]
};

async function safeExec(cmd, args, timeout = 4000) {
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, {
      timeout,
      windowsHide: true,
      maxBuffer: 1024 * 1024
    });
    return { ok: true, stdout: stdout.trim(), stderr: stderr.trim() };
  } catch (err) {
    return {
      ok: false,
      stdout: (err.stdout || '').toString().trim(),
      stderr: (err.stderr || err.message || '').toString().trim(),
      code: err.code
    };
  }
}

export async function detectWindowsProxy() {
  const envProxy = {
    HTTP_PROXY: process.env.HTTP_PROXY || process.env.http_proxy || '',
    HTTPS_PROXY: process.env.HTTPS_PROXY || process.env.https_proxy || '',
    ALL_PROXY: process.env.ALL_PROXY || process.env.all_proxy || '',
    NO_PROXY: process.env.NO_PROXY || process.env.no_proxy || ''
  };

  let systemProxyEnabled = false;
  let systemProxyServer = '';
  let systemProxyOverride = '';

  if (process.platform === 'win32') {
    const reg = await safeExec('reg.exe', [
      'query',
      'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'
    ]);
    if (reg.ok) {
      const enableMatch = reg.stdout.match(/ProxyEnable\s+REG_DWORD\s+0x([0-9a-fA-F]+)/i);
      const serverMatch = reg.stdout.match(/ProxyServer\s+REG_SZ\s+(.+)/i);
      const overrideMatch = reg.stdout.match(/ProxyOverride\s+REG_SZ\s+(.+)/i);
      systemProxyEnabled = enableMatch ? parseInt(enableMatch[1], 16) === 1 : false;
      systemProxyServer = serverMatch ? serverMatch[1].trim() : '';
      systemProxyOverride = overrideMatch ? overrideMatch[1].trim() : '';
    }
  }

  let effectiveProxyUrl = '';
  if (systemProxyEnabled && systemProxyServer) {
    const clean = systemProxyServer.includes('=')
      ? (systemProxyServer.split(';').find((s) => s.toLowerCase().startsWith('https=')) ||
          systemProxyServer.split(';').find((s) => s.toLowerCase().startsWith('http=')) ||
          systemProxyServer.split(';')[0]
        ).split('=').slice(1).join('=')
      : systemProxyServer;
    effectiveProxyUrl = /^https?:\/\//i.test(clean) || /^socks/i.test(clean) ? clean : `http://${clean}`;
  } else if (envProxy.HTTPS_PROXY || envProxy.HTTP_PROXY) {
    effectiveProxyUrl = envProxy.HTTPS_PROXY || envProxy.HTTP_PROXY;
  }

  return {
    systemProxyEnabled,
    systemProxyServer,
    systemProxyOverride,
    envProxy,
    effectiveProxyUrl
  };
}

export function hasActiveTunInterfaceFast() {
  const ifaces = os.networkInterfaces();
  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!addrs) continue;
    const ipv4 = addrs.find((a) => a.family === 'IPv4' && !a.internal)?.address || '';
    if (!ipv4) continue;
    if (TUN_KEYWORDS.test(name) || /^198\.1[89]\./.test(ipv4)) {
      return { up: true, name, ipv4 };
    }
  }
  return { up: false, name: '', ipv4: '' };
}

export function getPhysicalIpv4Interfaces(excludeNames = new Set()) {
  const ifaces = os.networkInterfaces();
  const list = [];
  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!addrs || excludeNames.has(name) || TUN_KEYWORDS.test(name)) continue;
    for (const a of addrs) {
      if (a.family !== 'IPv4' || a.internal) continue;
      if (/^(169\.254\.|198\.1[89]\.|127\.)/.test(a.address)) continue;
      list.push({ iface: name, ip: a.address });
    }
  }
  return list;
}

function parseRoutePrintForTun(stdout, tunIpv4Set) {
  let hasBroadTunRoute = false;
  let routeType = '';
  for (const rawLine of (stdout || '').split(/\r?\n/)) {
    const parts = rawLine.trim().split(/\s+/);
    if (parts.length < 5) continue;
    const [dest, mask, , ifaceIp] = parts;
    if (!tunIpv4Set.has(ifaceIp)) continue;
    if (dest === '0.0.0.0' && mask === '0.0.0.0') {
      return { hasBroadTunRoute: true, routeType: '0.0.0.0/0 默认路由' };
    }
    if ((dest === '0.0.0.0' && mask === '128.0.0.0') || (dest === '128.0.0.0' && (mask === '128.0.0.0' || mask === '248.0.0.0'))) {
      hasBroadTunRoute = true;
      routeType = '分段全局路由 (0.0.0.0/1)';
    }
  }
  return { hasBroadTunRoute, routeType };
}

export async function detectTunAdapters() {
  const ifaces = os.networkInterfaces();
  const detectedFromOs = [];

  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!addrs) continue;
    const ipv4 = addrs.find((a) => a.family === 'IPv4' && !a.internal)?.address || '';
    const ipv6 = addrs.find((a) => a.family === 'IPv6' && !a.internal)?.address || '';
    if (TUN_KEYWORDS.test(name) || /^198\.18\./.test(ipv4) || /^198\.19\./.test(ipv4)) {
      detectedFromOs.push({ name, ipv4, ipv6, source: 'os.networkInterfaces' });
    }
  }

  let defaultRouteAdapter = null;
  let tunHasDefaultRoute = false;
  let tunRouteMode = '';
  let psAdapters = [];

  if (process.platform === 'win32') {
    const psScript = `
      $adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | Select-Object Name, InterfaceDescription, ifIndex, Status
      $routes = Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1') -or $_.DestinationPrefix -like '128.0.0.0/*' } | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 16 InterfaceAlias, ifIndex, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric
      @{ adapters = @($adapters); routes = @($routes) } | ConvertTo-Json -Depth 4 -Compress
    `;
    const [res, routePrintRes] = await Promise.all([
      safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psScript], 5000),
      safeExec('route.exe', ['print', '-4'], 3500)
    ]);

    if (res.ok && res.stdout) {
      try {
        const parsed = JSON.parse(res.stdout);
        const adapters = Array.isArray(parsed.adapters) ? parsed.adapters : parsed.adapters ? [parsed.adapters] : [];
        const routes = Array.isArray(parsed.routes) ? parsed.routes : parsed.routes ? [parsed.routes] : [];
        psAdapters = adapters
          .filter((a) => TUN_KEYWORDS.test(`${a.Name || ''} ${a.InterfaceDescription || ''}`))
          .map((a) => ({
            name: a.Name,
            description: a.InterfaceDescription,
            ifIndex: a.ifIndex,
            status: a.Status
          }));
        if (routes.length > 0) {
          const defaultOnly = routes.find((r) => r.DestinationPrefix === '0.0.0.0/0');
          defaultRouteAdapter = defaultOnly || routes[0];
          const isTunRoute = (r) => {
            const alias = `${r.InterfaceAlias || ''}`;
            return (
              psAdapters.some((a) => a.ifIndex === r.ifIndex || a.name === alias) ||
              detectedFromOs.some((a) => a.name === alias) ||
              TUN_KEYWORDS.test(alias)
            );
          };
          const matchedDefault = routes.find((r) => r.DestinationPrefix === '0.0.0.0/0' && isTunRoute(r));
          const matchedSplit = routes.find((r) => (r.DestinationPrefix === '0.0.0.0/1' || r.DestinationPrefix === '128.0.0.0/1' || /^128\.0\.0\.0\//.test(r.DestinationPrefix || '')) && isTunRoute(r));
          if (matchedDefault) {
            tunHasDefaultRoute = true;
            tunRouteMode = '0.0.0.0/0 默认路由';
          } else if (matchedSplit) {
            tunHasDefaultRoute = true;
            tunRouteMode = `分段全局路由 (${matchedSplit.DestinationPrefix})`;
          }
        }
      } catch {
        // Ignore JSON parse error from PowerShell
      }
    }

    if (!tunHasDefaultRoute && routePrintRes.ok && detectedFromOs.length > 0) {
      const tunIpv4Set = new Set(detectedFromOs.map((a) => a.ipv4).filter(Boolean));
      const rp = parseRoutePrintForTun(routePrintRes.stdout, tunIpv4Set);
      if (rp.hasBroadTunRoute) {
        tunHasDefaultRoute = true;
        tunRouteMode = rp.routeType;
      }
    }
  }

  const allTunNames = new Set([
    ...detectedFromOs.map((a) => a.name),
    ...psAdapters.map((a) => a.name)
  ]);

  const tunDetected = allTunNames.size > 0;
  const tunReady = tunDetected && (tunHasDefaultRoute || detectedFromOs.some((a) => /^198\.1[89]\./.test(a.ipv4)));

  return {
    tunDetected,
    tunReady,
    tunHasDefaultRoute,
    tunRouteMode,
    defaultRouteAdapter,
    adapters: [...allTunNames].map((name) => {
      const osItem = detectedFromOs.find((a) => a.name === name);
      const psItem = psAdapters.find((a) => a.name === name);
      return {
        name,
        description: psItem?.description || '',
        ipv4: osItem?.ipv4 || '',
        ipv6: osItem?.ipv6 || ''
      };
    })
  };
}

export function probeTcpPort(host, port, timeoutMs = 450, family = 4) {
  return new Promise((resolve) => {
    const started = Date.now();
    const socket = net.connect({ host, port, family });
    let settled = false;

    const finish = (open, error = '') => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ host, port, open, latencyMs: Date.now() - started, error });
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false, 'TIMEOUT'));
    socket.once('error', (err) => finish(false, err.code || err.message));
  });
}

export async function probeLocalProxyPorts() {
  const results = await Promise.all(
    COMMON_PROXY_PORTS.map(async (item) => {
      const res = await probeTcpPort('127.0.0.1', item.port, 450, 4);
      return { ...item, ...res };
    })
  );
  const openPorts = results.filter((r) => r.open);
  return {
    status: 'info',
    openCount: openPorts.length,
    openPorts,
    scannedCount: results.length,
    summary:
      openPorts.length > 0
        ? `检测到 ${openPorts.length} 个本地代理端口在 127.0.0.1 监听：${openPorts.map((p) => p.port).join(', ')}（本机回环属正常现象）`
        : '常见本地代理端口均未在 127.0.0.1 监听'
  };
}

export async function probeDirectIpv6() {
  const targets = [
    { host: '2606:4700:4700::1111', port: 443, label: 'Cloudflare IPv6' },
    { host: '2001:4860:4860::8888', port: 443, label: 'Google IPv6' }
  ];
  const results = await Promise.all(
    targets.map(async (t) => {
      const r = await probeTcpPort(t.host, t.port, 2000, 6);
      return { ...t, ...r };
    })
  );
  const exposed = results.some((r) => r.open);
  return {
    status: exposed ? 'risk' : 'ok',
    exposed,
    results,
    summary: exposed
      ? '检测到公网 IPv6 直连可达！若代理未接管 IPv6 流量，可能暴露真实网络位置。'
      : '公网 IPv6 直连探测未通（已阻断或无 IPv6 公网路由）'
  };
}

function buildDnsQueryPacket(domain) {
  const txid = crypto.randomBytes(2);
  const header = Buffer.from([
    txid[0], txid[1],
    0x01, 0x00, // standard query, recursion desired
    0x00, 0x01, // QDCOUNT = 1
    0x00, 0x00, // ANCOUNT = 0
    0x00, 0x00, // NSCOUNT = 0
    0x00, 0x00  // ARCOUNT = 0
  ]);
  const labels = domain.split('.').map((part) => {
    const buf = Buffer.from(part, 'ascii');
    return Buffer.concat([Buffer.from([buf.length]), buf]);
  });
  const question = Buffer.concat([...labels, Buffer.from([0x00, 0x00, 0x01, 0x00, 0x01])]);
  return { txid, packet: Buffer.concat([header, question]) };
}

function parseDnsARecords(msg) {
  if (msg.length < 12) return [];
  const qd = msg.readUInt16BE(4);
  const an = msg.readUInt16BE(6);
  let off = 12;
  for (let i = 0; i < qd && off < msg.length; i++) {
    while (off < msg.length && msg[off] !== 0) {
      if ((msg[off] & 0xc0) === 0xc0) {
        off += 2;
        break;
      }
      off += msg[off] + 1;
    }
    if (off < msg.length && msg[off] === 0) off += 1;
    off += 4;
  }
  const ips = [];
  for (let i = 0; i < an && off + 12 <= msg.length; i++) {
    if ((msg[off] & 0xc0) === 0xc0) {
      off += 2;
    } else {
      while (off < msg.length && msg[off] !== 0) off += msg[off] + 1;
      off += 1;
    }
    if (off + 10 > msg.length) break;
    const type = msg.readUInt16BE(off);
    const rdlen = msg.readUInt16BE(off + 8);
    off += 10;
    if (type === 1 && rdlen === 4 && off + 4 <= msg.length) {
      ips.push(`${msg[off]}.${msg[off + 1]}.${msg[off + 2]}.${msg[off + 3]}`);
    }
    off += rdlen;
  }
  return ips;
}

function sendUdpDnsProbe(serverIp, label, domain = 'example.com', bindAddr = null, timeoutMs = 2000) {
  return new Promise((resolve) => {
    const started = Date.now();
    const { txid, packet } = buildDnsQueryPacket(domain);
    const sock = dgram.createSocket('udp4');
    let done = false;

    const finish = (responded, detail, ips = []) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.close(); } catch {}
      resolve({ serverIp, label, domain, bindAddr, responded, ips, latencyMs: Date.now() - started, detail });
    };

    const timer = setTimeout(() => finish(false, 'TIMEOUT / BLOCKED'), timeoutMs);
    sock.on('error', (err) => finish(false, err.code || err.message));
    sock.on('message', (msg) => {
      if (msg.length >= 12 && msg[0] === txid[0] && msg[1] === txid[1]) {
        const ips = parseDnsARecords(msg);
        finish(true, ips.length > 0 ? `返回 ${ips.join(', ')}` : `收到响应 (${msg.length}B)`, ips);
      }
    });

    const doSend = () => {
      sock.send(packet, 53, serverIp, (err) => {
        if (err) finish(false, err.code || err.message);
      });
    };
    if (bindAddr) {
      sock.bind(0, bindAddr, doSend);
    } else {
      doSend();
    }
  });
}

export async function probeUdp53Dns(physicalIfaces = []) {
  const phys = physicalIfaces[0] || null;
  const tasks = [
    sendUdpDnsProbe('1.1.1.1', '默认路由 DNS 出口溯源 (whoami.akamai.net)', 'whoami.akamai.net'),
    sendUdpDnsProbe('223.5.5.5', '默认路由 AI 域名测试 (claude.ai)', 'claude.ai')
  ];
  if (phys) {
    tasks.push(sendUdpDnsProbe('223.5.5.5', `物理网卡直连 223.5.5.5 (${phys.ip})`, 'example.com', phys.ip));
  }

  const results = await Promise.all(tasks);
  const whoamiRes = results[0];
  const claudeRes = results[1];
  const physDirectRes = results[2] || null;

  const physicalDirectLeaked = Boolean(physDirectRes?.responded);
  const dnsEgressIp = whoamiRes?.ips?.[0] || '';
  const splitDnsCnEgress = Boolean(dnsEgressIp && isOfflineCnCandidate(dnsEgressIp));
  const anyResponded = results.some((r) => r.responded);

  let status = 'ok';
  let summary = '明文 UDP/53 探测未直连响应（无明文 DNS 泄漏）';

  if (physicalDirectLeaked) {
    status = 'risk';
    summary = `物理网卡 (${phys.ip}) 可绕过代理直连 223.5.5.5 明文 UDP/53，存在真实 DNS 泄漏风险！`;
  } else if (splitDnsCnEgress) {
    status = 'warn';
    const aiNote = claudeRes?.ips?.length ? `AI 域名 (claude.ai → ${claudeRes.ips[0]}) 正常走代理` : 'AI 域名走代理规则';
    summary = `物理网卡明文直连已阻断，UDP/53 已由 TUN 劫持；但未命中代理规则的域名 DNS 出口位于国内 (${dnsEgressIp})，${aiNote}`;
  } else if (dnsEgressIp) {
    status = 'ok';
    summary = `UDP/53 由代理接管且 DNS 出口位于海外 (${dnsEgressIp})，物理网卡明文直连已阻断`;
  } else if (claudeRes?.responded) {
    status = 'ok';
    summary = 'UDP/53 已由本地 TUN 代理劫持接管（物理网卡明文直连已阻断）';
  }

  return {
    status,
    cnResponded: physicalDirectLeaked,
    physicalDirectLeaked,
    splitDnsCnEgress,
    dnsEgressIp,
    anyResponded,
    results,
    summary
  };
}

function parseStunXorMappedAddress(msg) {
  if (msg.length < 20) return null;
  const magicCookie = 0x2112a442;
  if (msg.readUInt32BE(4) !== magicCookie) return null;
  let offset = 20;
  while (offset + 4 <= msg.length) {
    const attrType = msg.readUInt16BE(offset);
    const attrLen = msg.readUInt16BE(offset + 2);
    const valueStart = offset + 4;
    if (valueStart + attrLen > msg.length) break;

    if (attrType === 0x0020 && attrLen >= 8) {
      // XOR-MAPPED-ADDRESS
      const family = msg[valueStart + 1];
      if (family === 0x01) {
        const port = msg.readUInt16BE(valueStart + 2) ^ (magicCookie >>> 16);
        const xip = msg.readUInt32BE(valueStart + 4) ^ magicCookie;
        const ip = `${(xip >>> 24) & 255}.${(xip >>> 16) & 255}.${(xip >>> 8) & 255}.${xip & 255}`;
        return { ip, port, attr: 'XOR-MAPPED-ADDRESS' };
      }
    } else if (attrType === 0x0001 && attrLen >= 8) {
      // MAPPED-ADDRESS
      const family = msg[valueStart + 1];
      if (family === 0x01) {
        const port = msg.readUInt16BE(valueStart + 2);
        const ip = `${msg[valueStart + 4]}.${msg[valueStart + 5]}.${msg[valueStart + 6]}.${msg[valueStart + 7]}`;
        return { ip, port, attr: 'MAPPED-ADDRESS' };
      }
    }
    offset = valueStart + ((attrLen + 3) & ~3);
  }
  return null;
}

async function sendStunProbe(host, port, bindAddr = null, scopeLabel = '默认路由', timeoutMs = 2200) {
  const started = Date.now();
  let ip;
  try {
    const resolved = await dns.promises.lookup(host, { family: 4 });
    ip = resolved.address;
  } catch (err) {
    return { host, port, bindAddr, scopeLabel, responded: false, mappedIp: null, latencyMs: Date.now() - started, detail: `DNS失败: ${err.code || err.message}` };
  }

  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    const txid = crypto.randomBytes(12);
    const req = Buffer.alloc(20);
    req.writeUInt16BE(0x0001, 0); // Binding Request
    req.writeUInt16BE(0x0000, 2); // Length 0
    req.writeUInt32BE(0x2112a442, 4); // Magic Cookie
    txid.copy(req, 8);

    let done = false;
    const finish = (responded, mappedIp, detail) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.close(); } catch {}
      resolve({ host, port, bindAddr, scopeLabel, serverIp: ip, responded, mappedIp, latencyMs: Date.now() - started, detail });
    };

    const timer = setTimeout(() => finish(false, null, 'TIMEOUT / BLOCKED'), timeoutMs);
    sock.on('error', (err) => finish(false, null, err.code || err.message));
    sock.on('message', (msg) => {
      if (msg.length >= 20 && msg.subarray(8, 20).equals(txid)) {
        const parsed = parseStunXorMappedAddress(msg);
        if (parsed) {
          finish(true, parsed.ip, `反射地址 ${parsed.ip}:${parsed.port}`);
        } else {
          finish(true, null, '收到 STUN 响应但无 IPv4 反射地址');
        }
      }
    });
    const doSend = () => {
      sock.send(req, port, ip, (err) => {
        if (err) finish(false, null, err.code || err.message);
      });
    };
    if (bindAddr) {
      sock.bind(0, bindAddr, doSend);
    } else {
      doSend();
    }
  });
}

export async function probeStunUdp(expectedExitIp = '', physicalIfaces = []) {
  const phys = physicalIfaces[0] || null;
  const tasks = [
    sendStunProbe('stun.cloudflare.com', 3478, null, '默认路由'),
    sendStunProbe('stun.l.google.com', 19302, null, '默认路由')
  ];
  if (phys) {
    tasks.push(sendStunProbe('stun.cloudflare.com', 3478, phys.ip, `物理网卡 ${phys.iface}`));
  }

  const results = await Promise.all(tasks);
  const defaultMappedIps = [...new Set(results.filter((r) => !r.bindAddr).map((r) => r.mappedIp).filter(Boolean))];
  const physicalMappedIps = [...new Set(results.filter((r) => Boolean(r.bindAddr)).map((r) => r.mappedIp).filter(Boolean))];
  const mappedIps = [...new Set([...defaultMappedIps, ...physicalMappedIps])];

  const defaultMismatched = defaultMappedIps.filter((ip) => !expectedExitIp || ip !== expectedExitIp);
  const physicalMismatched = physicalMappedIps.filter((ip) => !expectedExitIp || ip !== expectedExitIp);

  let status = 'ok';
  let summary = '默认路由与物理网卡 STUN UDP 探测均未获反射 IP（UDP 漏流已阻断）';

  if (defaultMismatched.length > 0 && expectedExitIp) {
    status = 'risk';
    summary = `默认路由 STUN UDP 暴露了与出口不一致的 IP：${defaultMismatched.join(', ')}（出口为 ${expectedExitIp}）`;
  } else if (physicalMismatched.length > 0 && phys) {
    status = 'warn';
    summary = `默认路由 UDP 已阻断，但绑定物理网卡 (${phys.ip}) 可绕过 TUN 反射真实 IP：${physicalMismatched.join(', ')}（已装 WebRTC 防护的浏览器不受影响，无扩展的桌面客户端存在泄露风险）`;
  } else if (mappedIps.length > 0) {
    status = 'ok';
    summary = `STUN UDP 反射 IP 与当前代理出口一致 (${mappedIps.join(', ')})`;
  }

  return { status, mappedIps, defaultMappedIps, physicalMappedIps, results, summary };
}

export function httpsRequestViaOptionalProxy(targetUrl, proxyUrl = '', timeoutMs = 4500, method = 'GET') {
  return new Promise((resolve) => {
    const started = Date.now();
    const u = new URL(targetUrl);
    let settled = false;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      resolve({ ...res, latencyMs: Date.now() - started });
    };

    const doDirect = () => {
      const req = https.request(
        {
          hostname: u.hostname,
          port: u.port || 443,
          path: u.pathname + u.search,
          method,
          timeout: timeoutMs,
          maxHeaderSize: 65536,
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36',
            Accept: 'application/json,text/plain,*/*'
          }
        },
        (res) => {
          const chunks = [];
          let total = 0;
          res.on('data', (c) => {
            if (total < 65536) {
              chunks.push(c);
              total += c.length;
            }
          });
          res.on('end', () => {
            finish({
              ok: true,
              statusCode: res.statusCode || 0,
              headers: res.headers || {},
              body: Buffer.concat(chunks).toString('utf8'),
              via: 'direct/tun'
            });
          });
        }
      );
      req.on('timeout', () => {
        req.destroy();
        finish({ ok: false, statusCode: 0, error: 'TIMEOUT', via: 'direct/tun' });
      });
      req.on('error', (err) => {
        finish({ ok: false, statusCode: 0, error: err.code || err.message, via: 'direct/tun' });
      });
      req.end();
    };

    if (!proxyUrl || !/^https?:\/\//i.test(proxyUrl)) {
      doDirect();
      return;
    }

    let pUrl;
    try {
      pUrl = new URL(proxyUrl);
    } catch {
      doDirect();
      return;
    }

    const connectReq = http.request({
      host: pUrl.hostname,
      port: Number(pUrl.port) || 80,
      method: 'CONNECT',
      path: `${u.hostname}:${u.port || 443}`,
      timeout: timeoutMs
    });

    connectReq.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        finish({ ok: false, statusCode: res.statusCode || 0, error: `PROXY_CONNECT_${res.statusCode}`, via: proxyUrl });
        return;
      }
      const tlsSocket = tls.connect({
        socket,
        servername: u.hostname
      });
      const req = https.request(
        {
          hostname: u.hostname,
          port: u.port || 443,
          path: u.pathname + u.search,
          method,
          createConnection: () => tlsSocket,
          timeout: timeoutMs,
          maxHeaderSize: 65536,
          headers: {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36',
            Accept: 'application/json,text/plain,*/*'
          }
        },
        (httpsRes) => {
          const chunks = [];
          let total = 0;
          httpsRes.on('data', (c) => {
            if (total < 65536) {
              chunks.push(c);
              total += c.length;
            }
          });
          httpsRes.on('end', () => {
            finish({
              ok: true,
              statusCode: httpsRes.statusCode || 0,
              headers: httpsRes.headers || {},
              body: Buffer.concat(chunks).toString('utf8'),
              via: proxyUrl
            });
          });
        }
      );
      req.on('timeout', () => {
        req.destroy();
        finish({ ok: false, statusCode: 0, error: 'TIMEOUT', via: proxyUrl });
      });
      req.on('error', (err) => {
        finish({ ok: false, statusCode: 0, error: err.code || err.message, via: proxyUrl });
      });
      req.end();
    });

    connectReq.on('timeout', () => {
      connectReq.destroy();
      finish({ ok: false, statusCode: 0, error: 'PROXY_TIMEOUT', via: proxyUrl });
    });
    connectReq.on('error', (err) => {
      finish({ ok: false, statusCode: 0, error: err.code || err.message, via: proxyUrl });
    });
    connectReq.end();
  });
}

export async function probeAiEndpoints(platforms = ['claude', 'openai', 'gemini'], proxyUrl = '') {
  const list = platforms.flatMap((p) => PLATFORM_ENDPOINTS[p] || []);
  const results = await Promise.all(
    list.map(async (ep) => {
      const r = await httpsRequestViaOptionalProxy(`https://${ep.host}${ep.path}`, proxyUrl, 5000, 'HEAD');
      const reachable = r.ok && r.statusCode > 0;
      const cfRay = r.headers?.['cf-ray'] || '';
      const cfChallenge = r.statusCode === 403 && Boolean(cfRay) && ep.id.endsWith('-web');
      const hardBlocked = r.statusCode === 403 && !cfRay && ep.id.endsWith('-web');
      return {
        ...ep,
        reachable,
        statusCode: r.statusCode || 0,
        latencyMs: r.latencyMs,
        via: r.via,
        error: r.error || '',
        status: !reachable ? 'risk' : hardBlocked ? 'warn' : 'ok',
        note: !reachable
          ? `不可达 (${r.error || '连接失败'})`
          : cfChallenge
            ? `边缘可达 (HTTP 403 Cloudflare 无头防护，浏览器可正常访问 · ${r.latencyMs}ms)`
            : hardBlocked
              ? `已连通但返回 HTTP 403（可能触发地区限制）`
              : `可达 (HTTP ${r.statusCode}, ${r.latencyMs}ms)`
      };
    })
  );
  return results;
}

export async function getSystemEnvironment() {
  let windowsTimezone = '';
  let systemLocale = '';
  let uiLocale = '';
  let homeLocation = '';
  let isAdmin = false;

  if (process.platform === 'win32') {
    const psLocaleScript = `
      [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
      $c = [System.Globalization.CultureInfo]::CurrentCulture.Name
      $u = [System.Globalization.CultureInfo]::CurrentUICulture.Name
      $loc = ''
      try { $loc = (Get-WinHomeLocation -ErrorAction SilentlyContinue).HomeLocation } catch {}
      @{ culture = $c; uiCulture = $u; homeLocation = $loc } | ConvertTo-Json -Compress
    `;
    const [tz, locRes, adminCheck] = await Promise.all([
      safeExec('tzutil.exe', ['/g'], 3000),
      safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psLocaleScript], 4000),
      safeExec('net.exe', ['session'], 2500)
    ]);
    windowsTimezone = tz.ok ? tz.stdout : '';
    if (locRes.ok && locRes.stdout) {
      try {
        const parsed = JSON.parse(locRes.stdout);
        systemLocale = parsed.culture || '';
        uiLocale = parsed.uiCulture || '';
        homeLocation = parsed.homeLocation || '';
      } catch {
        systemLocale = locRes.stdout;
      }
    }
    isAdmin = adminCheck.ok;
  }

  return {
    platform: process.platform,
    osRelease: os.release(),
    arch: os.arch(),
    hostname: os.hostname(),
    nodeVersion: process.version,
    windowsTimezone,
    systemLocale,
    uiLocale,
    homeLocation,
    ianaTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    isAdmin
  };
}

function parseProxyHostPort(raw = '') {
  if (!raw) return null;
  try {
    const normalized = /^https?:\/\/|^socks/i.test(raw) ? raw : `http://${raw}`;
    const u = new URL(normalized);
    const port = Number(u.port) || (u.protocol === 'https:' ? 443 : 80);
    return { host: u.hostname, port, raw };
  } catch {
    return null;
  }
}

export async function inspectTerminalEnvironment(tunReady = false, systemProxyUrl = '') {
  const envProxyKeys = ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY'];
  const proxyEnv = {};
  for (const k of envProxyKeys) {
    const val = process.env[k] || process.env[k.toLowerCase()] || '';
    if (val) proxyEnv[k] = val;
  }

  // Also check Windows persistent User/Machine environment proxy variables & git global proxy
  const gitProxy = { http: '', https: '' };
  if (process.platform === 'win32') {
    const [gitHttp, gitHttps, regEnv] = await Promise.all([
      safeExec('git.exe', ['config', '--global', '--get', 'http.proxy'], 2500),
      safeExec('git.exe', ['config', '--global', '--get', 'https.proxy'], 2500),
      safeExec(
        'powershell.exe',
        [
          '-NoProfile',
          '-NonInteractive',
          '-Command',
          "@{ HTTP_PROXY=[Environment]::GetEnvironmentVariable('HTTP_PROXY','User'); HTTPS_PROXY=[Environment]::GetEnvironmentVariable('HTTPS_PROXY','User'); ALL_PROXY=[Environment]::GetEnvironmentVariable('ALL_PROXY','User'); NO_PROXY=[Environment]::GetEnvironmentVariable('NO_PROXY','User') } | ConvertTo-Json -Compress"
        ],
        3500
      )
    ]);
    if (gitHttp.ok && gitHttp.stdout) gitProxy.http = gitHttp.stdout.trim();
    if (gitHttps.ok && gitHttps.stdout) gitProxy.https = gitHttps.stdout.trim();
    if (regEnv.ok && regEnv.stdout) {
      try {
        const parsed = JSON.parse(regEnv.stdout);
        for (const k of envProxyKeys) {
          if (parsed[k] && !proxyEnv[k]) proxyEnv[k] = String(parsed[k]);
        }
      } catch {
        // ignore
      }
    }
  }

  // Verify reachability of every configured proxy target (env + git)
  const configuredTargets = [];
  for (const [k, v] of Object.entries(proxyEnv)) {
    if (k === 'NO_PROXY') continue;
    const hp = parseProxyHostPort(v);
    if (hp) configuredTargets.push({ source: `ENV:${k}`, ...hp });
  }
  if (gitProxy.http) {
    const hp = parseProxyHostPort(gitProxy.http);
    if (hp) configuredTargets.push({ source: 'git:http.proxy', ...hp });
  }
  if (gitProxy.https) {
    const hp = parseProxyHostPort(gitProxy.https);
    if (hp) configuredTargets.push({ source: 'git:https.proxy', ...hp });
  }

  const proxyChecks = await Promise.all(
    configuredTargets.map(async (t) => {
      const probe = await probeTcpPort(t.host, t.port, 700, 4);
      return { ...t, reachable: probe.open, error: probe.error, latencyMs: probe.latencyMs };
    })
  );

  const deadProxies = proxyChecks.filter((p) => !p.reachable);
  let proxyEnvStatus = 'ok';
  let proxyEnvSummary = '未设置残留代理环境变量，终端流量统一由 TUN 接管';
  if (deadProxies.length > 0) {
    proxyEnvStatus = 'risk';
    proxyEnvSummary = `发现 ${deadProxies.length} 项失效终端代理配置（端口未监听）：${deadProxies.map((p) => `${p.source}=${p.host}:${p.port}`).join('、')}`;
  } else if (configuredTargets.length > 0) {
    proxyEnvStatus = 'ok';
    proxyEnvSummary = `终端已配置 ${configuredTargets.length} 项代理变量且目标端口可达 (${configuredTargets.map((p) => `${p.source}→${p.host}:${p.port}`).join('、')})`;
  } else if (!tunReady && !systemProxyUrl) {
    proxyEnvStatus = 'risk';
    proxyEnvSummary = '未检测到 TUN 网卡，且终端无 HTTP_PROXY / HTTPS_PROXY，CLI 工具（Claude Code / Codex / Gemini）将直连！';
  } else if (!tunReady && systemProxyUrl) {
    proxyEnvStatus = 'warn';
    proxyEnvSummary = `当前仅开启了系统代理 (${systemProxyUrl}) 而无 TUN，且终端未设置 HTTP_PROXY/HTTPS_PROXY；部分命令行工具可能不读系统代理而直连`;
  }

  // TLS & Locale/Timezone overrides in terminal environment
  const tlsInsecure = process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0';
  const customCa = [
    process.env.NODE_EXTRA_CA_CERTS ? `NODE_EXTRA_CA_CERTS` : '',
    process.env.SSL_CERT_FILE ? `SSL_CERT_FILE` : '',
    process.env.REQUESTS_CA_BUNDLE ? `REQUESTS_CA_BUNDLE` : ''
  ].filter(Boolean);
  const envTz = process.env.TZ || '';
  const envLang = process.env.LC_ALL || process.env.LANG || '';
  const cnEnvOverride = /Shanghai|Chongqing|Hong_Kong|PRC|CST-8/i.test(envTz) || /^zh[_-]/i.test(envLang);

  let tlsEnvStatus = 'ok';
  let tlsEnvSummary = '未发现禁用 TLS 校验或冲突的终端 TZ/LANG 环境变量';
  if (tlsInsecure) {
    tlsEnvStatus = 'warn';
    tlsEnvSummary = '检测到 NODE_TLS_REJECT_UNAUTHORIZED=0（已全局禁用 Node TLS 证书校验，存在中间人风险）';
  } else if (cnEnvOverride) {
    tlsEnvStatus = 'warn';
    tlsEnvSummary = `终端环境变量显式设置了中文区域/中国时区 (${[envTz && `TZ=${envTz}`, envLang && `LANG=${envLang}`].filter(Boolean).join(', ')})`;
  } else if (customCa.length > 0) {
    tlsEnvStatus = 'info';
    tlsEnvSummary = `检测到自定义根证书环境变量 (${customCa.join(', ')})，若非抓包调试请确认来源可信`;
  }

  return {
    proxyEnv,
    gitProxy,
    proxyChecks,
    proxyEnvStatus,
    proxyEnvSummary,
    tlsInsecure,
    customCa,
    envTz,
    envLang,
    tlsEnvStatus,
    tlsEnvSummary
  };
}

export async function runActiveNegativeProbes(platforms, expectedExitIp = '') {
  const [proxy, tun] = await Promise.all([detectWindowsProxy(), detectTunAdapters()]);
  const tunNameSet = new Set(tun.adapters.map((a) => a.name));
  const physicalIfaces = getPhysicalIpv4Interfaces(tunNameSet);

  const [localPorts, ipv6, udp53, stun, terminal] = await Promise.all([
    probeLocalProxyPorts(),
    probeDirectIpv6(),
    probeUdp53Dns(physicalIfaces),
    probeStunUdp(expectedExitIp, physicalIfaces),
    inspectTerminalEnvironment(tun.tunReady, proxy.effectiveProxyUrl)
  ]);

  const effectiveProxyForRequests = tun.tunReady ? '' : proxy.effectiveProxyUrl;
  const endpoints = await probeAiEndpoints(platforms, effectiveProxyForRequests);

  return {
    probedAt: new Date().toISOString(),
    routeMode: tun.tunReady
      ? `TUN 就绪 (${tun.adapters.map((a) => a.name).join(', ')})`
      : proxy.effectiveProxyUrl
        ? '系统/环境变量代理'
        : '直连（未检测到 TUN 或系统代理）',
    proxy,
    tun,
    localPorts,
    ipv6,
    udp53,
    stun,
    terminal,
    endpoints
  };
}
