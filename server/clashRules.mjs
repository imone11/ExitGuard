const PLATFORM_DOMAINS = {
  claude: [
    'anthropic.com',
    'claude.ai',
    'claude.com',
    'claudeusercontent.com'
  ],
  openai: [
    'openai.com',
    'chatgpt.com',
    'oaistatic.com',
    'oaiusercontent.com',
    'auth0.openai.com',
    'sora.com'
  ],
  gemini: [
    'gemini.google.com',
    'generativelanguage.googleapis.com',
    'aistudio.google.com',
    'makersuite.google.com',
    'alkalimakersuite-pa.clients6.google.com',
    'deepmind.google'
  ]
};

const PLATFORM_PROCESSES = {
  claude: ['Claude.exe', 'claude.exe', 'cowork-svc.exe'],
  openai: ['Codex.exe', 'ChatGPT.exe', 'codex.exe'],
  gemini: ['Antigravity.exe', 'language_server.exe', 'agy.exe', 'gemini.exe']
};

export function generateClashRules({
  platforms = ['claude', 'openai', 'gemini'],
  proxyGroup = 'AI-Dedicated',
  blockQuic = true,
  includeProcesses = true
} = {}) {
  const safeGroup = (proxyGroup || 'AI-Dedicated').replace(/[\r\n,'"`]/g, '').trim() || 'AI-Dedicated';
  const rules = [];

  if (blockQuic) {
    rules.push('# 拦截 QUIC (UDP 443)，避免 HTTP/3 绕过代理或分流异常');
    rules.push('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT');
  }

  for (const p of platforms) {
    const domains = PLATFORM_DOMAINS[p] || [];
    if (domains.length > 0) {
      rules.push(`# ${p.toUpperCase()} 核心域名防分裂固定出口`);
      for (const d of domains) {
        rules.push(`DOMAIN-SUFFIX,${d},${safeGroup}`);
      }
    }
    if (includeProcesses) {
      const procs = PLATFORM_PROCESSES[p] || [];
      for (const proc of procs) {
        rules.push(`PROCESS-NAME,${proc},${safeGroup}`);
      }
    }
  }

  const pureRules = rules.filter((r) => !r.startsWith('#'));

  const yaml = [
    '# ExitGuard 出口卫士 — Clash / FlClash / Mihomo 防分裂规则片段',
    `# 目标平台: ${platforms.join(', ')} | 固定策略组: ${safeGroup}`,
    '# 将以下 rules 插入到你的配置文件 rules 顶部（务必位于 GEOIP,CN,DIRECT 之前）',
    'rules:',
    ...rules.map((line) => (line.startsWith('#') ? `  ${line}` : `  - ${line}`))
  ].join('\n');

  const jsOverride = `// ExitGuard 出口卫士 — Clash Verge Rev / FlClash 覆写脚本 (Override JS)
// 在订阅覆写脚本中粘贴此函数，自动将 AI 域名/进程置顶并锁定到 "${safeGroup}" 策略组
function main(config) {
  const targetGroup = ${JSON.stringify(safeGroup)};
  const prependRules = ${JSON.stringify(pureRules, null, 4)};

  // 若订阅中原本不存在 "${safeGroup}" 策略组，自动补建（避免 Mihomo/Clash 加载报错）
  config['proxy-groups'] = Array.isArray(config['proxy-groups']) ? config['proxy-groups'] : [];
  const hasGroup = config['proxy-groups'].some((g) => g && g.name === targetGroup);
  if (!hasGroup) {
    const existingGroupNames = config['proxy-groups'].map((g) => g && g.name).filter(Boolean);
    const proxyNames = Array.isArray(config.proxies) ? config.proxies.map((p) => p && p.name).filter(Boolean) : [];
    const fallbackProxies = [...existingGroupNames.slice(0, 3), ...proxyNames.slice(0, 20)];
    if (fallbackProxies.length > 0) {
      config['proxy-groups'].unshift({
        name: targetGroup,
        type: 'select',
        proxies: fallbackProxies
      });
    }
  }

  config.rules = Array.isArray(config.rules) ? config.rules : [];
  const existing = new Set(config.rules);
  const toAdd = prependRules.filter((r) => !existing.has(r));
  config.rules = [...toAdd, ...config.rules];

  // 开启 respect-rules 时补齐 proxy-server-nameserver 防止 Mihomo 校验失败
  if (config.dns && typeof config.dns === 'object') {
    config.dns['respect-rules'] = true;
    if (!Array.isArray(config.dns['proxy-server-nameserver']) || config.dns['proxy-server-nameserver'].length === 0) {
      config.dns['proxy-server-nameserver'] = ['223.5.5.5', '119.29.29.29'];
    }
  }
  return config;
}
`;

  return { yaml, jsOverride, ruleCount: pureRules.length, proxyGroup: safeGroup, platforms };
}
