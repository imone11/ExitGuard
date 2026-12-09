import dgram from 'node:dgram';
import dns from 'node:dns';
import https from 'node:https';
import crypto from 'node:crypto';
import { isFakeIp, isOfflineCnCandidate } from './ipUtils.mjs';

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

export function evaluateUdp53Results(results = [], phys = null) {
  const whoamiRes = results[0];
  const claudeRes = results[1];
  const physDirectRes = results[2] || null;

  const physicalDirectLeaked = Boolean(physDirectRes?.responded);
  const rawDnsEgressIp = whoamiRes?.ips?.[0] || '';
  const fakeIpDetected = Boolean(rawDnsEgressIp && isFakeIp(rawDnsEgressIp));
  const dnsEgressIp = fakeIpDetected ? '' : rawDnsEgressIp;
  const splitDnsCnEgress = Boolean(dnsEgressIp && isOfflineCnCandidate(dnsEgressIp));
  const anyResponded = results.some((r) => r.responded);

  let status = 'ok';
  let summary = '明文 UDP/53 探测未直连响应（无明文 DNS 泄漏）';

  if (physicalDirectLeaked) {
    status = 'risk';
    summary = `物理网卡 (${phys?.ip || '物理网卡'}) 可绕过代理直连 223.5.5.5 明文 UDP/53，存在真实 DNS 泄漏风险！`;
  } else if (splitDnsCnEgress) {
    status = 'warn';
    const aiNote = claudeRes?.ips?.length ? `AI 域名 (claude.ai → ${claudeRes.ips[0]}) 正常走代理` : 'AI 域名走代理规则';
    summary = `物理网卡明文直连已阻断，UDP/53 已由 TUN 劫持；但未命中代理规则的域名 DNS 出口位于国内 (${dnsEgressIp})，${aiNote}`;
  } else if (fakeIpDetected) {
    status = 'ok';
    summary = `UDP/53 已由代理 FakeIP 接管（whoami 返回 ${rawDnsEgressIp}），物理网卡明文直连已阻断`;
  } else if (dnsEgressIp) {
    status = 'ok';
    summary = `UDP/53 由代理接管且 DNS 出口位于海外 (${dnsEgressIp})，物理网卡明文直连已阻断`;
  } else if (claudeRes?.responded) {
    status = 'ok';
    summary = 'UDP/53 已由本地 TUN 代理劫持接管（物理网卡明文直连已阻断）';
  } else if (!anyResponded) {
    status = 'untested';
    summary = 'UDP/53 探测均未收到响应（网络离线或全部超时，暂未完成确认）';
  }

  return {
    status,
    cnResponded: physicalDirectLeaked,
    physicalDirectLeaked,
    splitDnsCnEgress,
    fakeIpDetected,
    dnsEgressIp,
    anyResponded,
    results,
    summary
  };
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
  return evaluateUdp53Results(results, phys);
}

function formatIpv6Bytes(buf) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(buf.readUInt16BE(i).toString(16));
  }
  return groups.join(':').replace(/(^|:)0(:0)+(:|$)/, '::');
}

export function parseStunXorMappedAddress(msg, txid = null) {
  if (msg.length < 20) return null;
  const magicCookie = 0x2112a442;
  if (msg.readUInt32BE(4) !== magicCookie) return null;
  const msgTxid = txid && Buffer.isBuffer(txid) && txid.length === 12 ? txid : msg.subarray(8, 20);
  let offset = 20;
  while (offset + 4 <= msg.length) {
    const attrType = msg.readUInt16BE(offset);
    const attrLen = msg.readUInt16BE(offset + 2);
    const valueStart = offset + 4;
    if (valueStart + attrLen > msg.length) break;

    if (attrType === 0x0020 && attrLen >= 8) {
      const family = msg[valueStart + 1];
      if (family === 0x01) {
        const port = msg.readUInt16BE(valueStart + 2) ^ (magicCookie >>> 16);
        const xip = msg.readUInt32BE(valueStart + 4) ^ magicCookie;
        const ip = `${(xip >>> 24) & 255}.${(xip >>> 16) & 255}.${(xip >>> 8) & 255}.${xip & 255}`;
        return { ip, port, attr: 'XOR-MAPPED-ADDRESS' };
      }
      if (family === 0x02 && attrLen >= 20) {
        const port = msg.readUInt16BE(valueStart + 2) ^ (magicCookie >>> 16);
        const xorKey = Buffer.concat([msg.subarray(4, 8), msgTxid]);
        const addrBuf = Buffer.alloc(16);
        for (let i = 0; i < 16; i++) {
          addrBuf[i] = msg[valueStart + 4 + i] ^ xorKey[i];
        }
        return { ip: formatIpv6Bytes(addrBuf), port, attr: 'XOR-MAPPED-ADDRESS-V6' };
      }
    } else if (attrType === 0x0001 && attrLen >= 8) {
      const family = msg[valueStart + 1];
      if (family === 0x01) {
        const port = msg.readUInt16BE(valueStart + 2);
        const ip = `${msg[valueStart + 4]}.${msg[valueStart + 5]}.${msg[valueStart + 6]}.${msg[valueStart + 7]}`;
        return { ip, port, attr: 'MAPPED-ADDRESS' };
      }
      if (family === 0x02 && attrLen >= 20) {
        const port = msg.readUInt16BE(valueStart + 2);
        return { ip: formatIpv6Bytes(msg.subarray(valueStart + 4, valueStart + 20)), port, attr: 'MAPPED-ADDRESS-V6' };
      }
    }
    offset = valueStart + ((attrLen + 3) & ~3);
  }
  return null;
}

function resolveRealIpv4ViaLiteralDoh(host, timeoutMs = 2400) {
  const endpoints = [
    `https://1.1.1.1/dns-query?name=${encodeURIComponent(host)}&type=A`,
    `https://223.5.5.5/resolve?name=${encodeURIComponent(host)}&type=A`
  ];
  return new Promise((resolve) => {
    let idx = 0;
    const tryNext = () => {
      if (idx >= endpoints.length) return resolve('');
      const url = endpoints[idx++];
      const req = https.get(
        url,
        {
          timeout: timeoutMs,
          headers: { Accept: 'application/dns-json' }
        },
        (res) => {
          const chunks = [];
          res.on('data', (c) => chunks.push(c));
          res.on('end', () => {
            try {
              const json = JSON.parse(Buffer.concat(chunks).toString('utf8'));
              const hit = (Array.isArray(json.Answer) ? json.Answer : [])
                .filter((a) => a && a.type === 1 && typeof a.data === 'string')
                .map((a) => a.data.trim())
                .find((ip) => /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && !isFakeIp(ip));
              if (hit) return resolve(hit);
            } catch {
              // try next
            }
            tryNext();
          });
        }
      );
      req.on('timeout', () => {
        req.destroy();
        tryNext();
      });
      req.on('error', () => tryNext());
    };
    tryNext();
  });
}

async function sendStunProbe(host, port, bindAddr = null, scopeLabel = '默认路由', timeoutMs = 2200) {
  const started = Date.now();
  let ip = '';
  try {
    const resolved = await dns.promises.lookup(host, { family: 4 });
    ip = resolved.address;
    if (isFakeIp(ip)) {
      ip = await resolveRealIpv4ViaLiteralDoh(host, 2400);
      if (!ip) {
        return {
          host,
          port,
          bindAddr,
          scopeLabel,
          responded: false,
          dnsFailed: true,
          mappedIp: null,
          latencyMs: Date.now() - started,
          detail: 'FakeIP 下未能解析真实 STUN IP（已跳过虚拟地址）'
        };
      }
    }
  } catch (err) {
    return {
      host,
      port,
      bindAddr,
      scopeLabel,
      responded: false,
      dnsFailed: true,
      mappedIp: null,
      latencyMs: Date.now() - started,
      detail: `DNS失败: ${err.code || err.message}`
    };
  }

  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4');
    const txid = crypto.randomBytes(12);
    const req = Buffer.alloc(20);
    req.writeUInt16BE(0x0001, 0);
    req.writeUInt16BE(0x0000, 2);
    req.writeUInt32BE(0x2112a442, 4);
    txid.copy(req, 8);

    let done = false;
    const finish = (responded, mappedIp, detail) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.close(); } catch {}
      resolve({ host, port, bindAddr, scopeLabel, serverIp: ip, responded, dnsFailed: false, mappedIp, latencyMs: Date.now() - started, detail });
    };

    const timer = setTimeout(() => finish(false, null, 'TIMEOUT / BLOCKED'), timeoutMs);
    sock.on('error', (err) => finish(false, null, err.code || err.message));
    sock.on('message', (msg) => {
      if (msg.length >= 20 && msg.subarray(8, 20).equals(txid)) {
        const parsed = parseStunXorMappedAddress(msg, txid);
        if (parsed) {
          finish(true, parsed.ip, `反射地址 ${parsed.ip}:${parsed.port}`);
        } else {
          finish(true, null, '收到 STUN 响应但无有效反射地址');
        }
      }
    });
    const doSend = () => {
      sock.send(req, port, ip, (err) => {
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
  const allFailedOrSkipped = results.every((r) => !r.responded) && results.some((r) => r.dnsFailed);

  let status = 'ok';
  let summary = '默认路由与物理网卡 STUN UDP 探测均未获反射 IP（UDP 漏流已阻断）';

  if (allFailedOrSkipped) {
    status = 'untested';
    summary = 'STUN 探测未能解析目标地址（DNS 失败或仅返回 FakeIP，暂无法确认）';
  } else if (defaultMismatched.length > 0 && expectedExitIp) {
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
