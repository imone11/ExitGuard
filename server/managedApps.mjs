import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { appendEvent } from './state.mjs';
import { recordJournalEntry } from './journal.mjs';

const execFileAsync = promisify(execFile);

export const PER_APP_PHYSICAL_PREFIX = 'ExitGuard_App_Physical_Direct_';
export const PER_APP_KILLSWITCH_PREFIX = 'ExitGuard_App_KillSwitch_';
export const PER_APP_MANUAL_PREFIX = 'ExitGuard_App_Manual_';

let msixCache = { fetchedAt: 0, entries: [] };
const MSIX_CACHE_TTL_MS = 30_000;

async function safeExec(cmd, args, timeout = 5000) {
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, {
      timeout,
      windowsHide: true,
      maxBuffer: 4 * 1024 * 1024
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

/**
 * Pure helper: scan PATH + extra bin dirs for command shims/executables without spawning shell processes.
 */
export function findCommandInPath(commandNames = [], { envPath = process.env.PATH || '', extraDirs = [] } = {}) {
  const dirs = [
    ...envPath
      .split(path.delimiter)
      .map((d) => d.trim().replace(/^"|"$/g, ''))
      .filter(Boolean),
    ...extraDirs.filter(Boolean)
  ];
  const seen = new Set();
  for (const dir of dirs) {
    const key = dir.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    for (const name of commandNames) {
      const full = path.join(dir, name);
      try {
        if (fs.existsSync(full) && fs.statSync(full).isFile()) {
          return full;
        }
      } catch {
        // ignore inaccessible dir
      }
    }
  }
  return '';
}

/**
 * Read MSIX package root folders from HKCU registry (works without admin rights and without Appx COM permission issues).
 */
export async function queryInstalledMsixPackages({ force = false } = {}) {
  if (process.platform !== 'win32') return [];
  const now = Date.now();
  if (!force && msixCache.fetchedAt > 0 && now - msixCache.fetchedAt < MSIX_CACHE_TTL_MS) {
    return msixCache.entries;
  }

  const psScript = `
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $root = 'HKCU:\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages'
    $list = @()
    if (Test-Path $root) {
      Get-ChildItem $root -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match 'Claude|OpenAI|ChatGPT|Codex|Anthropic|Gemini|Cursor|Windsurf' } | ForEach-Object {
        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        if ($p -and $p.PackageRootFolder) {
          $list += @{ name = $_.PSChildName; root = [string]$p.PackageRootFolder }
        }
      }
    }
    ConvertTo-Json -InputObject @($list) -Compress
  `;

  const res = await safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psScript], 4500);
  let entries = [];
  if (res.ok && res.stdout) {
    try {
      const parsed = JSON.parse(res.stdout);
      entries = (Array.isArray(parsed) ? parsed : [parsed]).filter((e) => e && e.name && e.root);
    } catch {
      entries = [];
    }
  }
  msixCache = { fetchedAt: now, entries };
  return entries;
}

function findMsixExe(msixPackages, pkgRegex, relativeExePaths = []) {
  const matched = msixPackages
    .filter((p) => pkgRegex.test(p.name))
    .sort((a, b) => b.name.localeCompare(a.name));
  for (const pkg of matched) {
    for (const rel of relativeExePaths) {
      const candidate = path.join(pkg.root, rel);
      try {
        if (fs.existsSync(candidate)) {
          return { executablePath: candidate, installSource: 'Microsoft Store / MSIX', packageName: pkg.name, packageRoot: pkg.root };
        }
      } catch {
        // ignore unreadable WindowsApps ACL
      }
    }
    // Even if WindowsApps folder ACL blocks fs.existsSync, AppxManifest or package root itself proves installation
    if (pkg.root && relativeExePaths.length > 0) {
      return {
        executablePath: path.join(pkg.root, relativeExePaths[0]),
        installSource: 'Microsoft Store / MSIX',
        packageName: pkg.name,
        packageRoot: pkg.root
      };
    }
  }
  return null;
}

function findFirstExistingFile(candidates = []) {
  for (const p of candidates) {
    if (!p) continue;
    try {
      if (fs.existsSync(p) && fs.statSync(p).isFile()) return p;
    } catch {
      // ignore
    }
  }
  return '';
}

function isDedicatedExePath(p = '') {
  if (!p) return false;
  const lower = p.toLowerCase();
  if (!lower.endsWith('.exe')) return false;
  const base = path.basename(lower);
  // NEVER allow firewall per-app rules on shared runtimes/shells
  const forbidden = new Set(['node.exe', 'cmd.exe', 'powershell.exe', 'pwsh.exe', 'conhost.exe', 'wt.exe', 'windowsterminal.exe', 'python.exe']);
  return !forbidden.has(base);
}

/**
 * Unwrap an npm/PATH CLI shim (.cmd/.ps1) to its embedded native .exe binary when present.
 * Checks both direct "%dp0%\...\.exe" invocation inside .cmd shims and known package relative paths.
 * Never returns shared runtimes like node.exe.
 */
export function resolveEmbeddedNativeCliExe(shimPath = '', embeddedRelPaths = []) {
  if (!shimPath) return '';
  const ext = path.extname(shimPath).toLowerCase();
  if (ext === '.exe') return isDedicatedExePath(shimPath) ? shimPath : '';

  const shimDir = path.dirname(shimPath);

  // 1. Inspect .cmd shim (or sibling .cmd if .ps1 was matched) for direct "%dp0%\...\foo.exe" invocation
  const cmdCandidates = ext === '.cmd' ? [shimPath] : [shimPath.replace(/\.[^.]+$/, '.cmd')];
  for (const cmdFile of cmdCandidates) {
    try {
      if (!fs.existsSync(cmdFile) || !fs.statSync(cmdFile).isFile()) continue;
      const content = fs.readFileSync(cmdFile, 'utf8');
      const m = content.match(/"%dp0%\\([^"\r\n]+\.exe)"/i);
      if (m) {
        const candidate = path.resolve(shimDir, m[1]);
        if (isDedicatedExePath(candidate) && fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return candidate;
        }
      }
    } catch {
      // ignore unreadable shim
    }
  }

  // 2. Check known embedded native binary paths relative to shimDir (e.g. npm global prefix)
  for (const rel of embeddedRelPaths) {
    if (!rel) continue;
    const candidate = path.resolve(shimDir, rel);
    try {
      if (isDedicatedExePath(candidate) && fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return candidate;
      }
    } catch {
      // ignore
    }
  }

  return '';
}

/**
 * Discover all managed AI desktop apps & CLI tools on this machine.
 */
export async function discoverManagedApps({ forceMsix = false } = {}) {
  const isWin = process.platform === 'win32';
  const home = os.homedir();
  const localAppData = process.env.LOCALAPPDATA || path.join(home, 'AppData', 'Local');
  const appData = process.env.APPDATA || path.join(home, 'AppData', 'Roaming');
  const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
  const programFilesX86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';

  const extraCliDirs = [
    path.join(appData, 'npm'),
    path.join(home, '.local', 'bin'),
    path.join(localAppData, 'agy', 'bin'),
    path.join(localAppData, 'Programs', 'Microsoft VS Code', 'bin', 'copilot-shim')
  ];

  const msixPackages = isWin ? await queryInstalledMsixPackages({ force: forceMsix }) : [];

  // Squirrel Claude Desktop versions under %LOCALAPPDATA%\AnthropicClaude\app-*
  const claudeSquirrelCandidates = [
    path.join(localAppData, 'AnthropicClaude', 'claude.exe'),
    path.join(localAppData, 'Programs', 'claude-desktop', 'Claude.exe'),
    path.join(programFiles, 'Claude', 'Claude.exe')
  ];
  const claudeSquirrelRoot = path.join(localAppData, 'AnthropicClaude');
  if (isWin && fs.existsSync(claudeSquirrelRoot)) {
    try {
      const appDirs = fs
        .readdirSync(claudeSquirrelRoot, { withFileTypes: true })
        .filter((d) => d.isDirectory() && /^app-/i.test(d.name))
        .map((d) => d.name)
        .sort()
        .reverse();
      for (const dir of appDirs) {
        claudeSquirrelCandidates.unshift(path.join(claudeSquirrelRoot, dir, 'claude.exe'));
      }
    } catch {
      // ignore
    }
  }

  const resolveCompanionExes = (baseDir, primaryExe, companionRelExes = []) => {
    if (!baseDir || !companionRelExes.length) return [];
    const primaryLower = (primaryExe || '').toLowerCase();
    const seen = new Set();
    const found = [];
    for (const rel of companionRelExes) {
      if (!rel) continue;
      const full = path.resolve(baseDir, rel);
      const lower = full.toLowerCase();
      if (lower === primaryLower || seen.has(lower)) continue;
      try {
        if (fs.existsSync(full) && fs.statSync(full).isFile()) {
          seen.add(lower);
          found.push(full);
        }
      } catch {
        // ignore unreadable companion path
      }
    }
    return found;
  };

  const resolveDesktop = ({ msixRegex, msixRelExes = [], fileCandidates = [], companionRelExes = [], configDir = '' }) => {
    if (!isWin) {
      return { installed: false, executablePath: '', companionExes: [], installSource: '', configDirExists: Boolean(configDir && fs.existsSync(configDir)) };
    }
    const msixHit = msixRegex ? findMsixExe(msixPackages, msixRegex, msixRelExes) : null;
    if (msixHit) {
      return {
        installed: true,
        executablePath: msixHit.executablePath,
        companionExes: resolveCompanionExes(msixHit.packageRoot, msixHit.executablePath, companionRelExes),
        installSource: msixHit.installSource,
        configDirExists: Boolean(configDir && fs.existsSync(configDir))
      };
    }
    const exe = findFirstExistingFile(fileCandidates);
    return {
      installed: Boolean(exe),
      executablePath: exe,
      companionExes: exe ? resolveCompanionExes(path.dirname(exe), exe, companionRelExes) : [],
      installSource: exe ? '本地安装 (.exe)' : '',
      configDirExists: Boolean(configDir && fs.existsSync(configDir))
    };
  };

  const resolveCli = ({ commandNames = [], extraCandidates = [], embeddedRelPaths = [], configDir = '' }) => {
    const foundInPath = isWin ? findCommandInPath(commandNames, { extraDirs: extraCliDirs }) : '';
    const found = foundInPath || (isWin ? findFirstExistingFile(extraCandidates) : '');
    const ext = found ? path.extname(found).toLowerCase() : '';
    const embeddedExe = found && ext !== '.exe' && isWin ? resolveEmbeddedNativeCliExe(found, embeddedRelPaths) : '';
    const effectivePath = embeddedExe || found;
    const installSource = !found
      ? ''
      : ext === '.exe'
        ? '原生可执行 CLI (.exe)'
        : embeddedExe
          ? 'npm 原生二进制 (.exe)'
          : '全局命令行垫片 (PATH / npm)';
    return {
      installed: Boolean(effectivePath),
      executablePath: effectivePath,
      installSource,
      configDirExists: Boolean(configDir && fs.existsSync(configDir))
    };
  };

  const definitions = [
    // --- Desktop Apps ---
    {
      id: 'claude_desktop',
      name: 'Claude 桌面版',
      kind: 'desktop',
      platform: 'claude',
      brand: 'claude',
      description: 'Anthropic 官方桌面客户端',
      configDir: path.join(appData, 'Claude'),
      ...resolveDesktop({
        msixRegex: /^Claude_/i,
        msixRelExes: ['app\\claude.exe', 'app\\Claude.exe', 'Claude.exe'],
        fileCandidates: claudeSquirrelCandidates,
        companionRelExes: [
          'app\\resources\\cowork-svc.exe',
          'app\\resources\\claude-ssh-proxy.exe',
          'resources\\cowork-svc.exe',
          'resources\\claude-ssh-proxy.exe'
        ],
        configDir: path.join(appData, 'Claude')
      })
    },
    {
      id: 'chatgpt_desktop',
      name: 'ChatGPT 桌面版',
      kind: 'desktop',
      platform: 'openai',
      brand: 'openai',
      description: 'OpenAI ChatGPT 桌面客户端',
      configDir: path.join(localAppData, 'OpenAI'),
      ...resolveDesktop({
        msixRegex: /^OpenAI\.ChatGPT-Desktop_/i,
        msixRelExes: ['app\\ChatGPT.exe', 'ChatGPT.exe'],
        fileCandidates: [
          path.join(localAppData, 'Programs', 'ChatGPT', 'ChatGPT.exe'),
          path.join(programFiles, 'ChatGPT', 'ChatGPT.exe'),
          path.join(programFilesX86, 'ChatGPT', 'ChatGPT.exe')
        ],
        configDir: path.join(localAppData, 'OpenAI')
      })
    },
    {
      id: 'codex_desktop',
      name: 'Codex 桌面版',
      kind: 'desktop',
      platform: 'openai',
      brand: 'codex',
      description: 'OpenAI Codex 桌面客户端',
      configDir: path.join(localAppData, 'Codex'),
      ...resolveDesktop({
        msixRegex: /^OpenAI\.Codex_/i,
        msixRelExes: ['app\\Codex.exe', 'Codex.exe'],
        fileCandidates: [
          path.join(localAppData, 'Programs', 'Codex', 'Codex.exe'),
          path.join(programFiles, 'Codex', 'Codex.exe')
        ],
        companionRelExes: [
          'app\\ChatGPT.exe',
          'app\\resources\\codex.exe',
          'app\\resources\\codex-command-runner.exe',
          'app\\resources\\cua_node\\bin\\node.exe',
          'ChatGPT.exe',
          'resources\\codex.exe',
          'resources\\codex-command-runner.exe'
        ],
        configDir: path.join(localAppData, 'Codex')
      })
    },
    {
      id: 'antigravity_desktop',
      name: '反重力桌面版',
      kind: 'desktop',
      platform: 'gemini',
      brand: 'antigravity',
      description: 'Google Antigravity 桌面客户端',
      configDir: path.join(localAppData, 'antigravity'),
      ...resolveDesktop({
        fileCandidates: [
          path.join(localAppData, 'Programs', 'antigravity', 'Antigravity.exe'),
          path.join(localAppData, 'Programs', 'Antigravity', 'Antigravity.exe'),
          path.join(programFiles, 'Antigravity', 'Antigravity.exe')
        ],
        companionRelExes: [
          'resources\\bin\\language_server.exe',
          'resources\\bin\\language_server_windows_x64.exe'
        ],
        configDir: path.join(localAppData, 'antigravity')
      })
    },
    {
      id: 'deepseek_harness_desktop',
      name: 'DeepSeek Harness 桌面版',
      kind: 'desktop',
      platform: 'other',
      brand: 'deepseek',
      description: 'DeepSeek Harness 桌面客户端',
      configDir: path.join(localAppData, 'Programs', 'DeepSeek Harness'),
      ...resolveDesktop({
        fileCandidates: [
          path.join(localAppData, 'Programs', 'DeepSeek Harness', 'DeepSeek Harness.exe'),
          path.join(programFiles, 'DeepSeek Harness', 'DeepSeek Harness.exe')
        ],
        configDir: path.join(localAppData, 'Programs', 'DeepSeek Harness')
      })
    },
    {
      id: 'cc_switch_desktop',
      name: 'CC Switch 桌面版',
      kind: 'desktop',
      platform: 'claude',
      brand: 'ccswitch',
      description: 'Claude / Codex 多配置切换工具',
      configDir: path.join(localAppData, 'Programs', 'CC Switch'),
      ...resolveDesktop({
        fileCandidates: [
          path.join(localAppData, 'Programs', 'CC Switch', 'cc-switch.exe'),
          path.join(programFiles, 'CC Switch', 'cc-switch.exe')
        ],
        configDir: path.join(localAppData, 'Programs', 'CC Switch')
      })
    },
    {
      id: 'cursor_desktop',
      name: 'Cursor 桌面版',
      kind: 'desktop',
      platform: 'other',
      brand: 'cursor',
      description: 'Cursor AI 代码编辑器',
      configDir: path.join(home, '.cursor'),
      ...resolveDesktop({
        fileCandidates: [
          path.join(localAppData, 'Programs', 'cursor', 'Cursor.exe'),
          path.join(programFiles, 'cursor', 'Cursor.exe')
        ],
        configDir: path.join(home, '.cursor')
      })
    },
    {
      id: 'windsurf_desktop',
      name: 'Windsurf 桌面版',
      kind: 'desktop',
      platform: 'other',
      brand: 'windsurf',
      description: 'Windsurf AI 代码编辑器',
      configDir: path.join(home, '.codeium'),
      ...resolveDesktop({
        fileCandidates: [
          path.join(localAppData, 'Programs', 'Windsurf', 'Windsurf.exe'),
          path.join(programFiles, 'Windsurf', 'Windsurf.exe')
        ],
        configDir: path.join(home, '.codeium')
      })
    },

    // --- CLI Tools ---
    {
      id: 'claude_code_cli',
      name: 'Claude Code CLI',
      kind: 'cli',
      platform: 'claude',
      brand: 'cli-claude',
      description: 'Anthropic Claude Code 终端命令行工具',
      configDir: path.join(home, '.claude'),
      ...resolveCli({
        commandNames: ['claude.exe', 'claude.cmd', 'claude.ps1'],
        extraCandidates: [path.join(home, '.local', 'bin', 'claude.exe')],
        embeddedRelPaths: [
          path.join('node_modules', '@anthropic-ai', 'claude-code', 'bin', 'claude.exe'),
          path.join('node_modules', '@anthropic-ai', 'claude-code', 'node_modules', '@anthropic-ai', 'claude-code-win32-x64', 'claude.exe'),
          path.join('node_modules', '@anthropic-ai', 'claude-code-win32-x64', 'claude.exe'),
          path.join('node_modules', '@anthropic-ai', 'claude-code', 'node_modules', '@anthropic-ai', 'claude-code-win32-arm64', 'claude.exe'),
          path.join('node_modules', '@anthropic-ai', 'claude-code-win32-arm64', 'claude.exe')
        ],
        configDir: path.join(home, '.claude')
      })
    },
    {
      id: 'codex_cli',
      name: 'Codex CLI',
      kind: 'cli',
      platform: 'openai',
      brand: 'cli-codex',
      description: 'OpenAI Codex 终端命令行工具',
      configDir: path.join(home, '.codex'),
      ...resolveCli({
        commandNames: ['codex.exe', 'codex.cmd', 'codex.ps1'],
        embeddedRelPaths: [
          path.join('node_modules', '@openai', 'codex', 'node_modules', '@openai', 'codex-win32-x64', 'vendor', 'x86_64-pc-windows-msvc', 'bin', 'codex.exe'),
          path.join('node_modules', '@openai', 'codex-win32-x64', 'vendor', 'x86_64-pc-windows-msvc', 'bin', 'codex.exe'),
          path.join('node_modules', '@openai', 'codex', 'vendor', 'x86_64-pc-windows-msvc', 'bin', 'codex.exe'),
          path.join('node_modules', '@openai', 'codex', 'node_modules', '@openai', 'codex-win32-arm64', 'vendor', 'aarch64-pc-windows-msvc', 'bin', 'codex.exe'),
          path.join('node_modules', '@openai', 'codex-win32-arm64', 'vendor', 'aarch64-pc-windows-msvc', 'bin', 'codex.exe')
        ],
        configDir: path.join(home, '.codex')
      })
    },
    {
      id: 'agy_cli',
      name: 'Antigravity CLI (agy)',
      kind: 'cli',
      platform: 'gemini',
      brand: 'cli-agy',
      description: 'Google Antigravity 命令行工具 (agy)',
      configDir: path.join(home, '.gemini', 'antigravity-cli'),
      ...resolveCli({
        commandNames: ['agy.exe', 'agy.cmd', 'agy.ps1'],
        extraCandidates: [path.join(localAppData, 'agy', 'bin', 'agy.exe')],
        configDir: path.join(home, '.gemini', 'antigravity-cli')
      })
    },
    {
      id: 'copilot_cli',
      name: 'GitHub Copilot CLI',
      kind: 'cli',
      platform: 'other',
      brand: 'cli-copilot',
      description: 'GitHub Copilot 终端命令行工具',
      configDir: path.join(home, '.copilot'),
      ...resolveCli({
        commandNames: ['copilot.exe', 'copilot.cmd', 'copilot.ps1'],
        extraCandidates: [path.join(localAppData, 'Programs', 'Microsoft VS Code', 'bin', 'copilot-shim', 'copilot.exe')],
        configDir: path.join(home, '.copilot')
      })
    },
    {
      id: 'gemini_cli',
      name: 'Gemini CLI',
      kind: 'cli',
      platform: 'gemini',
      brand: 'cli-gemini',
      description: 'Google Gemini CLI 终端命令行工具',
      configDir: path.join(home, '.gemini'),
      ...resolveCli({
        commandNames: ['gemini.exe', 'gemini.cmd', 'gemini.ps1'],
        configDir: path.join(home, '.gemini')
      })
    }
  ];

  return definitions.map((d) => {
    const firewallSupported = d.installed && isDedicatedExePath(d.executablePath);
    const companionExes = Array.isArray(d.companionExes) ? d.companionExes : [];
    const firewallTargets = firewallSupported
      ? [...new Set([d.executablePath, ...companionExes].filter(Boolean))]
      : [];
    return {
      ...d,
      companionExes,
      firewallSupported,
      firewallTargets
    };
  });
}

/**
 * Collect live Windows processes with PID, PPID, Name, ExecutablePath, CommandLine, and MainWindowHandle.
 * Uses Win32_Process (CIM) with graceful fallback to Get-Process when WMI/CIM is restricted.
 */
export async function collectWindowsProcesses() {
  if (process.platform !== 'win32') return [];
  const psScript = `
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    $winMap = @{}
    try {
      Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        $winMap[[int]$_.Id] = ($_.MainWindowHandle -ne 0)
      }
    } catch {}
    $out = @()
    try {
      $procs = Get-CimInstance Win32_Process -ErrorAction Stop
      foreach ($p in $procs) {
        $pidInt = [int]$p.ProcessId
        $out += @{
          pid = $pidInt
          ppid = [int]$p.ParentProcessId
          name = [string]$p.Name
          executablePath = if ($p.ExecutablePath) { [string]$p.ExecutablePath } else { '' }
          commandLine = if ($p.CommandLine) { [string]$p.CommandLine } else { '' }
          hasWindow = [bool]$winMap[$pidInt]
        }
      }
    } catch {
      Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        $path = ''
        try { $path = [string]$_.Path } catch {}
        $out += @{
          pid = [int]$_.Id
          ppid = 0
          name = ([string]$_.ProcessName + '.exe')
          executablePath = $path
          commandLine = ''
          hasWindow = ($_.MainWindowHandle -ne 0)
        }
      }
    }
    ConvertTo-Json -InputObject @($out) -Compress
  `;

  const res = await safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psScript], 7000);
  if (!res.ok || !res.stdout) return [];
  try {
    const parsed = JSON.parse(res.stdout);
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    return [];
  }
}

/**
 * Pure matching classifier: maps a single OS process record to one managed app ID (or null).
 * Carefully disambiguates desktop Electron binaries vs CLI shims/Node workers and never matches ExitGuard itself.
 */
export function matchProcessToManagedApp(proc) {
  if (!proc || !proc.name) return null;
  const name = String(proc.name).toLowerCase();
  const exe = String(proc.executablePath || '').toLowerCase();
  const cmd = String(proc.commandLine || '').toLowerCase();

  // Never match ExitGuard itself
  if (exe.includes('exitguard') || cmd.includes('exitguard')) return null;

  // --- Desktop binaries ---
  if (name === 'claude.exe') {
    // Native Claude Code CLI lives in .local\bin or npm/node_global; Desktop lives in WindowsApps\Claude_ or AnthropicClaude or Programs\claude
    const isCliBin = exe.includes('\\.local\\bin\\') || exe.includes('node_global') || exe.includes('\\npm\\') || exe.includes('claude-code');
    return isCliBin ? 'claude_code_cli' : 'claude_desktop';
  }
  if (name === 'chatgpt.exe') {
    return exe.includes('windowsapps\\openai.codex') ? 'codex_desktop' : 'chatgpt_desktop';
  }
  if (name === 'codex.exe') {
    const isDesktop = exe.includes('windowsapps\\openai.codex') || exe.includes('\\programs\\codex\\') || exe.includes('program files\\codex\\');
    return isDesktop ? 'codex_desktop' : 'codex_cli';
  }
  if (name === 'codex-command-runner.exe' || name === 'codex-code-mode-host.exe') {
    return 'codex_desktop';
  }
  if (name === 'antigravity.exe') return 'antigravity_desktop';
  if (name === 'language_server.exe' || name === 'language_server_windows_x64.exe') {
    if (exe.includes('antigravity') || cmd.includes('antigravity')) return 'antigravity_desktop';
  }
  if (name === 'cowork-svc.exe' || name === 'claude-ssh-proxy.exe' || name === 'claude-ssh-broker.exe') {
    return 'claude_desktop';
  }
  if (name === 'deepseek harness.exe') return 'deepseek_harness_desktop';
  if (name === 'cc-switch.exe') return 'cc_switch_desktop';
  if (name === 'cursor.exe') return 'cursor_desktop';
  if (name === 'windsurf.exe') return 'windsurf_desktop';

  // --- Native CLI binaries ---
  if (name === 'agy.exe') return 'agy_cli';
  if (name === 'copilot.exe') return 'copilot_cli';
  if (name === 'gemini.exe') return 'gemini_cli';

  // --- Node.js / cmd / pwsh wrapped CLI tools ---
  if (name === 'node.exe' || name === 'bun.exe') {
    if (exe.includes('windowsapps\\openai.codex') || exe.includes('\\cua_node\\')) {
      return 'codex_desktop';
    }
    if (!cmd) return null;
    if (/@anthropic-ai[\\/]claude-code|[\\/]claude-code[\\/]|[\\/]node_global[\\/]claude\b|[\\/]npm[\\/]claude\b/.test(cmd)) {
      return 'claude_code_cli';
    }
    if (/@openai[\\/]codex|[\\/]codex-cli[\\/]|[\\/]node_global[\\/]codex\b|[\\/]npm[\\/]codex\b/.test(cmd)) {
      return 'codex_cli';
    }
    if (/@google[\\/]gemini-cli|[\\/]gemini-cli[\\/]|[\\/]node_global[\\/]gemini\b/.test(cmd)) {
      return 'gemini_cli';
    }
    if (/@github[\\/]copilot|[\\/]copilot-cli[\\/]/.test(cmd)) {
      return 'copilot_cli';
    }
  }

  return null;
}

/**
 * Pure analyzer: combines discovered catalog, live OS process snapshot, and active firewall rules
 * to compute per-app running processes, orphan residues, isolation rule counts, and defense status.
 */
export function analyzeManagedAppProcesses(
  catalog = [],
  processSnapshot = [],
  firewallRules = [],
  { protectedPids = new Set() } = {}
) {
  const allLivePids = new Set(processSnapshot.map((p) => Number(p.pid)).filter((n) => n > 0));
  const fwRuleNames = (firewallRules || []).map((r) => (typeof r === 'string' ? r : r?.name || '')).filter(Boolean);

  // Group matched processes by app ID
  const byApp = new Map();
  for (const app of catalog) byApp.set(app.id, []);

  for (const proc of processSnapshot) {
    const pid = Number(proc.pid);
    if (!pid || protectedPids.has(pid)) continue;
    const appId = matchProcessToManagedApp(proc);
    if (!appId || !byApp.has(appId)) continue;
    byApp.get(appId).push(proc);
  }

  const apps = catalog.map((app) => {
    const rawProcs = byApp.get(app.id) || [];
    const matchedProcs = rawProcs.map((proc) => {
      const pid = Number(proc.pid);
      const ppid = Number(proc.ppid) || 0;
      const cmd = String(proc.commandLine || '');
      const hasWindow = Boolean(proc.hasWindow);
      const parentAlive = ppid > 0 ? allLivePids.has(ppid) : true;

      let isOrphan = false;
      let orphanReason = '';

      if (app.kind === 'desktop') {
        const isSubWorker = /--type=(renderer|gpu-process|utility|broker|crashpad|zygote|network)|--utility-sub-type=|--headless/i.test(cmd);
        const procLower = String(proc.name || '').toLowerCase();
        const isCompanionEngine = /(language_server|cowork-svc|claude-ssh-|codex-command-runner|codex-code-mode-host)/i.test(procLower);
        if ((isSubWorker || (isCompanionEngine && !hasWindow)) && ppid > 0 && !parentAlive) {
          isOrphan = true;
          orphanReason = `父进程 PID ${ppid} 已退出，子工作进程残留`;
        }
      } else {
        // CLI process whose parent shell/terminal is gone (ppid > 0 && !parentAlive)
        if (ppid > 0 && !parentAlive && !hasWindow) {
          isOrphan = true;
          orphanReason = `宿主终端/父进程 PID ${ppid} 已关闭，后台 CLI 进程残留`;
        }
      }

      return {
        pid,
        ppid,
        name: String(proc.name || ''),
        executablePath: String(proc.executablePath || ''),
        commandPreview: cmd.length > 160 ? `${cmd.slice(0, 160)}…` : cmd,
        hasWindow,
        isOrphan,
        orphanReason
      };
    });

    const manualRuleName = `${PER_APP_MANUAL_PREFIX}${app.id}`;
    const killSwitchRuleName = `${PER_APP_KILLSWITCH_PREFIX}${app.id}`;
    const physicalRuleName = `${PER_APP_PHYSICAL_PREFIX}${app.id}`;
    const matchRule = (n, base) => n === base || n.startsWith(`${base}__`);

    const matchedRules = fwRuleNames.filter(
      (n) => matchRule(n, manualRuleName) || matchRule(n, killSwitchRuleName) || matchRule(n, physicalRuleName)
    );
    const manualBlocked = matchedRules.some((n) => matchRule(n, manualRuleName));
    const killSwitchBlocked = matchedRules.some((n) => matchRule(n, killSwitchRuleName));
    const physicalAntiDirectActive = matchedRules.some((n) => matchRule(n, physicalRuleName));

    const defenseStatus =
      manualBlocked || killSwitchBlocked
        ? 'isolated'
        : physicalAntiDirectActive
          ? 'anti_direct'
          : 'allowed';

    const orphanCount = matchedProcs.filter((p) => p.isOrphan).length;

    return {
      ...app,
      // If a process is actively running even if detection missed install path, mark installed true
      installed: app.installed || matchedProcs.length > 0,
      runningCount: matchedProcs.length,
      orphanCount,
      firewallRuleCount: matchedRules.length,
      firewallRules: matchedRules,
      manualBlocked,
      killSwitchBlocked,
      physicalAntiDirectActive,
      defenseStatus,
      processes: matchedProcs
    };
  });

  // Sort: installed first, then desktop apps & running apps prominently, keeping catalog order within each group
  const sortedApps = [...apps].sort((a, b) => {
    if (a.installed !== b.installed) return a.installed ? -1 : 1;
    return 0;
  });

  const summary = {
    totalApps: sortedApps.length,
    installedCount: sortedApps.filter((a) => a.installed).length,
    desktopInstalledCount: sortedApps.filter((a) => a.installed && a.kind === 'desktop').length,
    cliInstalledCount: sortedApps.filter((a) => a.installed && a.kind === 'cli').length,
    runningAppsCount: sortedApps.filter((a) => a.runningCount > 0).length,
    totalRunningProcesses: sortedApps.reduce((acc, a) => acc + a.runningCount, 0),
    totalOrphanProcesses: sortedApps.reduce((acc, a) => acc + a.orphanCount, 0),
    totalIsolatedRules: sortedApps.reduce((acc, a) => acc + a.firewallRuleCount, 0)
  };

  return {
    scannedAt: new Date().toISOString(),
    summary,
    apps: sortedApps
  };
}

/**
 * Full live snapshot combining app/CLI discovery, process inspection, and active firewall rules.
 */
export async function getManagedAppsSnapshot(firewallRules = [], { forceMsix = false } = {}) {
  const [catalog, procs] = await Promise.all([
    discoverManagedApps({ forceMsix }),
    collectWindowsProcesses()
  ]);
  const protectedPids = new Set([process.pid, process.ppid].filter((n) => Number.isInteger(n) && n > 0));
  return analyzeManagedAppProcesses(catalog, procs, firewallRules, { protectedPids });
}

/**
 * Safely terminate managed app/CLI processes by exact verified PIDs.
 * scope: 'orphans' | 'app' | 'all'
 */
export async function cleanupManagedProcesses(
  { scope = 'orphans', appId = '', orphansOnly = false } = {},
  firewallRules = [],
  state = null
) {
  if (process.platform !== 'win32') {
    return { ok: true, killedCount: 0, killedPids: [], errors: [], snapshot: await getManagedAppsSnapshot(firewallRules) };
  }

  const before = await getManagedAppsSnapshot(firewallRules);
  const protectedPids = new Set([process.pid, process.ppid].filter((n) => Number.isInteger(n) && n > 0));
  const targets = [];

  for (const app of before.apps) {
    if (scope === 'app' && app.id !== appId) continue;
    for (const proc of app.processes) {
      if (protectedPids.has(proc.pid)) continue;
      if (scope === 'orphans' || orphansOnly) {
        if (!proc.isOrphan) continue;
      }
      targets.push({ appId: app.id, appName: app.name, kind: app.kind, pid: proc.pid, isOrphan: proc.isOrphan });
    }
  }

  const killedPids = [];
  const errors = [];
  const affectedApps = new Set();

  for (const t of targets) {
    const args = ['/F', '/PID', String(t.pid)];
    const res = await safeExec('taskkill.exe', args, 4000);
    if (res.ok) {
      killedPids.push(t.pid);
      affectedApps.add(t.appName);
    } else if (!/not found|没有找到进程/i.test(`${res.stdout} ${res.stderr}`)) {
      errors.push(`${t.appName} (PID ${t.pid}): ${res.stderr || res.stdout}`);
    }
  }

  if (state && killedPids.length > 0) {
    const label =
      scope === 'orphans'
        ? `一键清理 ${killedPids.length} 个孤儿残留进程`
        : scope === 'all'
          ? `全清 ${killedPids.length} 个受管应用进程`
          : `已清理 ${[...affectedApps].join('、')} (${killedPids.length} 个进程)`;
    appendEvent(state, 'warn', 'protection', label, `受影响应用: ${[...affectedApps].join('、')} · PID: ${killedPids.join(', ')}`);
  }

  const snapshot = await getManagedAppsSnapshot(firewallRules);
  return {
    ok: errors.length === 0,
    killedCount: killedPids.length,
    killedPids,
    affectedApps: [...affectedApps],
    errors,
    snapshot
  };
}

/**
 * Toggle manual per-app Windows Firewall outbound isolation rule (ExitGuard_App_Manual_<appId>).
 */
export async function setManagedAppIsolation(appId, block, state = null) {
  const catalog = await discoverManagedApps();
  const app = catalog.find((a) => a.id === appId);
  if (!app) {
    return { ok: false, error: `未知受管应用: ${appId}` };
  }
  const ruleName = `${PER_APP_MANUAL_PREFIX}${app.id}`;

  if (!block) {
    const psDel = `$r = Get-NetFirewallRule -DisplayName '${ruleName}','${ruleName}__*' -ErrorAction SilentlyContinue; if ($r) { $r | Remove-NetFirewallRule -ErrorAction SilentlyContinue; Write-Output $r.Count } else { Write-Output 0 }`;
    const psRes = await safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psDel], 4500);
    if (!psRes.ok) {
      const delRes = await safeExec('netsh.exe', ['advfirewall', 'firewall', 'delete', 'rule', `name=${ruleName}`], 4000);
      if (!delRes.ok && !/No rules match|没有与指定标准相匹配的规则/i.test(`${delRes.stdout} ${delRes.stderr}`)) {
        return {
          ok: false,
          requiresAdmin: true,
          error: `放行 ${app.name} 需要管理员权限 (${delRes.stderr || delRes.stdout})`,
          previewCommand: `netsh advfirewall firewall delete rule name=${ruleName}`
        };
      }
    }
    if (state) {
      appendEvent(state, 'ok', 'protection', `已解除受管应用隔离 (${app.name})`, `已删除防火墙出站规则 ${ruleName}*`);
    }
    return { ok: true, ruleName, blocked: false };
  }

  if (!app.installed || !app.firewallSupported) {
    return {
      ok: false,
      error: `${app.name} 当前无独立 .exe 路径（基于共用 Node.js 或未安装），请通过域名/hosts 或全局防直连规则守护，避免误封 node.exe`
    };
  }

  const targets = Array.isArray(app.firewallTargets) && app.firewallTargets.length > 0 ? app.firewallTargets : [app.executablePath];
  const ruleEntries = targets.map((exePath, idx) => ({
    name: idx === 0 ? ruleName : `${ruleName}__c${idx}`,
    exePath
  }));
  const previewCommand = ruleEntries
    .map((e) => `netsh advfirewall firewall add rule name=${e.name} dir=out action=block program="${e.exePath}"`)
    .join('\n');

  if (process.platform !== 'win32') {
    return { ok: false, error: '当前非 Windows 平台', previewCommand };
  }

  // Delete stale duplicates first
  const psClean = `Get-NetFirewallRule -DisplayName '${ruleName}','${ruleName}__*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue`;
  await safeExec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psClean], 4000);
  recordJournalEntry('per_app_manual', { appId: app.id, name: app.name, ruleName, targetCount: ruleEntries.length });

  let appliedCount = 0;
  for (const entry of ruleEntries) {
    const addRes = await safeExec(
      'netsh.exe',
      ['advfirewall', 'firewall', 'add', 'rule', `name=${entry.name}`, 'dir=out', 'action=block', `program=${entry.exePath}`],
      4500
    );
    if (addRes.ok) appliedCount++;
  }
  if (appliedCount === 0) {
    return {
      ok: false,
      requiresAdmin: true,
      error: `隔离 ${app.name} 需要以管理员身份运行 ExitGuard`,
      previewCommand
    };
  }

  if (state) {
    appendEvent(
      state,
      'warn',
      'protection',
      `已手动隔离受管应用出站 (${app.name})`,
      `已下发 ${appliedCount} 条防火墙出站隔离规则（覆盖主程序${ruleEntries.length > 1 ? `及 ${ruleEntries.length - 1} 个伴生引擎` : ''}）`
    );
  }
  return { ok: true, ruleName, blocked: true, executablePath: app.executablePath, ruleCount: appliedCount };
}
