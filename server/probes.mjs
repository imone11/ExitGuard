import os from 'node:os';
import net from 'node:net';
import tls from 'node:tls';
import https from 'node:https';
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { isFakeIp, isOfflineCnCandidate, isPublicRoutableIp } from './ipUtils.mjs';
import { evaluateUdp53Results, parseStunXorMappedAddress, probeStunUdp, probeUdp53Dns } from './dnsStunProbes.mjs';

export { evaluateUdp53Results, isFakeIp, isOfflineCnCandidate, isPublicRoutableIp, parseStunXorMappedAddress, probeStunUdp, probeUdp53Dns };

const execFileAsync = promisify(execFile);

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
  } else if (envProxy.HTTPS_PROXY || envProxy.HTTP_PROXY || envProxy.ALL_PROXY) {
    effectiveProxyUrl = envProxy.HTTPS_PROXY || envProxy.HTTP_PROXY || envProxy.ALL_PROXY;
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

export function getPhysicalIpv6Interfaces(excludeNames = new Set()) {
  const ifaces = os.networkInterfaces();
  const list = [];
  for (const [name, addrs] of Object.entries(ifaces)) {
    if (!addrs || excludeNames.has(name) || TUN_KEYWORDS.test(name)) continue;
    for (const a of addrs) {
      if (a.family !== 'IPv6' || a.internal) continue;
      const cleanIp = String(a.address || '').split('%')[0].trim();
      if (!isPublicRoutableIp(cleanIp)) continue;
      list.push({ iface: name, ip: cleanIp });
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

/**
 * Pure Node.js SOCKS5 CONNECT handshake (ATYP=0x03 domain name so DNS resolves remotely via proxy).
 */
export function openSocks5Tunnel(proxyUrl, targetHost, targetPort, timeoutMs = 4500) {
  return new Promise((resolve, reject) => {
    let pUrl;
    try {
      pUrl = new URL(proxyUrl);
    } catch {
      reject(new Error('INVALID_SOCKS5_URL'));
      return;
    }

    const proxyHost = pUrl.hostname;
    const proxyPort = Number(pUrl.port) || 1080;
    const username = decodeURIComponent(pUrl.username || '');
    const password = decodeURIComponent(pUrl.password || '');
    const hasAuth = Boolean(username || password);

    const socket = net.connect({ host: proxyHost, port: proxyPort });
    let settled = false;
    let stage = 'greeting';
    let buf = Buffer.alloc(0);

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(new Error('SOCKS5_TIMEOUT'));
    }, timeoutMs);

    const fail = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      reject(err instanceof Error ? err : new Error(String(err)));
    };

    const succeed = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.removeListener('data', onData);
      socket.removeListener('error', onError);
      socket.removeListener('close', onClose);
      resolve(socket);
    };

    const sendConnect = () => {
      stage = 'connect';
      const hostBuf = Buffer.from(targetHost, 'utf8');
      if (hostBuf.length > 255) {
        fail(new Error('SOCKS5_HOST_TOO_LONG'));
        return;
      }
      const req = Buffer.alloc(4 + 1 + hostBuf.length + 2);
      req[0] = 0x05; // VER
      req[1] = 0x01; // CMD = CONNECT
      req[2] = 0x00; // RSV
      req[3] = 0x03; // ATYP = DOMAINNAME (remote DNS resolution)
      req[4] = hostBuf.length;
      hostBuf.copy(req, 5);
      req.writeUInt16BE(Number(targetPort) || 443, 5 + hostBuf.length);
      socket.write(req);
    };

    const onError = (err) => fail(new Error(err.code || err.message || 'SOCKS5_SOCKET_ERROR'));
    const onClose = () => fail(new Error('SOCKS5_CLOSED_PREMATURELY'));

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);

      if (stage === 'greeting') {
        if (buf.length < 2) return;
        const ver = buf[0];
        const method = buf[1];
        buf = buf.subarray(2);
        if (ver !== 0x05) return fail(new Error('SOCKS5_BAD_VERSION'));
        if (method === 0x00) {
          sendConnect();
          return;
        }
        if (method === 0x02 && hasAuth) {
          stage = 'auth';
          const uBuf = Buffer.from(username, 'utf8');
          const pBuf = Buffer.from(password, 'utf8');
          const authReq = Buffer.concat([
            Buffer.from([0x01, uBuf.length]),
            uBuf,
            Buffer.from([pBuf.length]),
            pBuf
          ]);
          socket.write(authReq);
          return;
        }
        return fail(new Error(`SOCKS5_AUTH_REJECTED_${method}`));
      }

      if (stage === 'auth') {
        if (buf.length < 2) return;
        const status = buf[1];
        buf = buf.subarray(2);
        if (status !== 0x00) return fail(new Error('SOCKS5_AUTH_FAILED'));
        sendConnect();
        return;
      }

      if (stage === 'connect') {
        if (buf.length < 4) return;
        const ver = buf[0];
        const rep = buf[1];
        const atyp = buf[3];
        if (ver !== 0x05) return fail(new Error('SOCKS5_BAD_REPLY_VER'));
        if (rep !== 0x00) return fail(new Error(`SOCKS5_CONNECT_FAILED_${rep}`));
        let needed = 4;
        if (atyp === 0x01) needed += 4 + 2;
        else if (atyp === 0x04) needed += 16 + 2;
        else if (atyp === 0x03) {
          if (buf.length < 5) return;
          needed += 1 + buf[4] + 2;
        } else {
          return fail(new Error(`SOCKS5_BAD_ATYP_${atyp}`));
        }
        if (buf.length < needed) return;
        succeed();
      }
    };

    socket.on('error', onError);
    socket.on('close', onClose);
    socket.on('data', onData);
    socket.on('connect', () => {
      const methods = hasAuth ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]);
      socket.write(methods);
    });
  });
}

export function httpsRequestViaOptionalProxy(targetUrl, proxyUrl = '', timeoutMs = 4500, method = 'GET', options = {}) {
  const allowDirect = options.allowDirect !== false;
  return new Promise((resolve) => {
    const started = Date.now();
    const u = new URL(targetUrl);
    let settled = false;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      resolve({ ...res, latencyMs: Date.now() - started });
    };

    const runHttpsOverSocket = (rawSocket, viaLabel) => {
      const tlsSocket = tls.connect({
        socket: rawSocket,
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
              via: viaLabel
            });
          });
        }
      );
      req.on('timeout', () => {
        req.destroy();
        tlsSocket.destroy();
        finish({ ok: false, statusCode: 0, error: 'TIMEOUT', via: viaLabel });
      });
      req.on('error', (err) => {
        tlsSocket.destroy();
        finish({ ok: false, statusCode: 0, error: err.code || err.message, via: viaLabel });
      });
      req.end();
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

    const trimmedProxy = (proxyUrl || '').trim();
    if (!trimmedProxy) {
      if (!allowDirect) {
        finish({ ok: false, statusCode: 0, error: 'DIRECT_BLOCKED_NO_PROXY', via: 'blocked' });
        return;
      }
      doDirect();
      return;
    }

    // Strict No-Direct-Fallback: once a proxy URL is supplied, NEVER silently fall back to doDirect()!
    if (/^socks5h?:\/\/|^socks:\/\//i.test(trimmedProxy)) {
      openSocks5Tunnel(trimmedProxy, u.hostname, Number(u.port) || 443, timeoutMs)
        .then((sock) => runHttpsOverSocket(sock, trimmedProxy))
        .catch((err) => {
          finish({ ok: false, statusCode: 0, error: err.message || 'SOCKS5_ERROR', via: trimmedProxy });
        });
      return;
    }

    if (!/^https?:\/\//i.test(trimmedProxy)) {
      finish({ ok: false, statusCode: 0, error: 'UNSUPPORTED_PROXY_SCHEME', via: trimmedProxy });
      return;
    }

    let pUrl;
    try {
      pUrl = new URL(trimmedProxy);
    } catch {
      finish({ ok: false, statusCode: 0, error: 'INVALID_PROXY_URL', via: trimmedProxy });
      return;
    }

    const connectHeaders = {};
    if (pUrl.username || pUrl.password) {
      const token = Buffer.from(`${decodeURIComponent(pUrl.username)}:${decodeURIComponent(pUrl.password)}`).toString('base64');
      connectHeaders['Proxy-Authorization'] = `Basic ${token}`;
    }

    const connectReq = http.request({
      host: pUrl.hostname,
      port: Number(pUrl.port) || 80,
      method: 'CONNECT',
      path: `${u.hostname}:${u.port || 443}`,
      headers: connectHeaders,
      timeout: timeoutMs
    });

    connectReq.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        finish({ ok: false, statusCode: res.statusCode || 0, error: `PROXY_CONNECT_${res.statusCode}`, via: trimmedProxy });
        return;
      }
      runHttpsOverSocket(socket, trimmedProxy);
    });

    connectReq.on('timeout', () => {
      connectReq.destroy();
      finish({ ok: false, statusCode: 0, error: 'PROXY_TIMEOUT', via: trimmedProxy });
    });
    connectReq.on('error', (err) => {
      finish({ ok: false, statusCode: 0, error: err.code || err.message, via: trimmedProxy });
    });
    connectReq.end();
  });
}

export async function probeAiEndpoints(platforms = ['claude', 'openai', 'gemini'], proxyUrl = '', options = {}) {
  const list = platforms.flatMap((p) => PLATFORM_ENDPOINTS[p] || []);
  const results = await Promise.all(
    list.map(async (ep) => {
      const r = await httpsRequestViaOptionalProxy(`https://${ep.host}${ep.path}`, proxyUrl, 5000, 'HEAD', options);
      const reachable = r.ok && r.statusCode > 0;
      const cfRay = r.headers?.['cf-ray'] || '';
      const cfChallenge = r.statusCode === 403 && Boolean(cfRay) && ep.id.endsWith('-web');
      const hardBlocked = r.statusCode === 403 && (!cfRay || !ep.id.endsWith('-web'));
      const directBlocked = r.error === 'DIRECT_BLOCKED_NO_PROXY';
      return {
        ...ep,
        reachable,
        statusCode: r.statusCode || 0,
        latencyMs: r.latencyMs,
        via: r.via,
        error: r.error || '',
        status: !reachable ? 'risk' : hardBlocked ? 'warn' : 'ok',
        note: directBlocked
          ? '已阻止裸连探测（未检出 TUN 或代理，禁止静默直连）'
          : !reachable
            ? `不可达 (${r.error || '连接失败'})`
            : cfChallenge
              ? `边缘可达 (HTTP 403 Cloudflare 无头防护，浏览器可正常访问 · ${r.latencyMs}ms)`
              : hardBlocked
                ? `已连通但返回 HTTP 403（可能触发地区或访问限制 · ${r.latencyMs}ms）`
                : `可达 (HTTP ${r.statusCode}, ${r.latencyMs}ms)`
      };
    })
  );
  return results;
}

export async function detectWindowsFirewallProfiles() {
  if (process.platform !== 'win32') {
    return {
      checked: false,
      allEnabled: true,
      anyDisabled: false,
      profiles: { domain: null, private: null, public: null },
      summary: '非 Windows 平台'
    };
  }

  const res = await safeExec('netsh.exe', ['advfirewall', 'show', 'allprofiles', 'state'], 3500);
  if (!res.ok || !res.stdout) {
    return {
      checked: false,
      allEnabled: false,
      anyDisabled: false,
      profiles: { domain: null, private: null, public: null },
      summary: '无法读取 Windows 防火墙状态'
    };
  }

  const profiles = { domain: null, private: null, public: null };
  let currentKey = null;
  for (const rawLine of res.stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (/Domain Profile|域配置文件/i.test(line)) currentKey = 'domain';
    else if (/Private Profile|专用配置文件/i.test(line)) currentKey = 'private';
    else if (/Public Profile|公用配置文件/i.test(line)) currentKey = 'public';
    else if (currentKey && /^(State|状态)\s+/i.test(line)) {
      if (/\bON\b|启用/i.test(line)) profiles[currentKey] = true;
      else if (/\bOFF\b|关闭/i.test(line)) profiles[currentKey] = false;
    }
  }

  const knownValues = Object.values(profiles).filter((v) => v !== null);
  const checked = knownValues.length > 0;
  const disabledNames = [];
  if (profiles.domain === false) disabledNames.push('域(Domain)');
  if (profiles.private === false) disabledNames.push('专用(Private)');
  if (profiles.public === false) disabledNames.push('公用(Public)');

  const anyDisabled = disabledNames.length > 0;
  const allEnabled = checked && !anyDisabled;

  return {
    checked,
    allEnabled,
    anyDisabled,
    profiles,
    summary: !checked
      ? '未能解析 Windows 防火墙配置状态'
      : anyDisabled
        ? `警告：Windows 防火墙以下配置文件已关闭（${disabledNames.join('、')}），防火墙阻断规则将失效！`
        : 'Windows Defender 防火墙（域/专用/公用）均已启用'
  };
}

export async function getSystemEnvironment() {
  let windowsTimezone = '';
  let systemLocale = '';
  let uiLocale = '';
  let homeLocation = '';
  let homeGeoId = null;
  let locationConsent = '';
  let isAdmin = false;
  let firewallProfiles = {
    checked: false,
    allEnabled: true,
    anyDisabled: false,
    profiles: { domain: null, private: null, public: null },
    summary: ''
  };

  if (process.platform === 'win32') {
    const psLocaleScript = `
      [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
      $c = [System.Globalization.CultureInfo]::CurrentCulture.Name
      $u = [System.Globalization.CultureInfo]::CurrentUICulture.Name
      $loc = ''
      $geo = $null
      try { $hl = Get-WinHomeLocation -ErrorAction SilentlyContinue; $loc = $hl.HomeLocation; $geo = $hl.GeoId } catch {}
      $consent = ''
      try { $consent = (Get-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Name Value -ErrorAction SilentlyContinue).Value } catch {}
      $isAdmin = $false
      try { $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch {}
      @{ culture = $c; uiCulture = $u; homeLocation = $loc; geoId = $geo; locationConsent = $consent; isAdmin = $isAdmin } | ConvertTo-Json -Compress
    `;
    const [tz, locRes, adminCheck, fwProfiles] = await Promise.all([
      safeExec('tzutil.exe', ['/g'], 3000),
      safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psLocaleScript], 6000),
      safeExec('net.exe', ['session'], 2500),
      detectWindowsFirewallProfiles()
    ]);
    windowsTimezone = tz.ok ? tz.stdout : '';
    let psIsAdmin = false;
    if (locRes.ok && locRes.stdout) {
      try {
        const parsed = JSON.parse(locRes.stdout);
        systemLocale = parsed.culture || '';
        uiLocale = parsed.uiCulture || '';
        homeLocation = parsed.homeLocation || '';
        homeGeoId = typeof parsed.geoId === 'number' ? parsed.geoId : null;
        locationConsent = parsed.locationConsent || '';
        psIsAdmin = Boolean(parsed.isAdmin);
      } catch {
        systemLocale = locRes.stdout;
      }
    }
    isAdmin = psIsAdmin || adminCheck.ok;
    firewallProfiles = fwProfiles;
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
    homeGeoId,
    locationConsent,
    ianaTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    isAdmin,
    firewallProfiles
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

export async function runActiveNegativeProbes(platforms, expectedExitIp = '', options = {}) {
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
  const allowDirect = tun.tunReady || !options.noDirectFallback;
  const endpoints = await probeAiEndpoints(platforms, effectiveProxyForRequests, { allowDirect });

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
