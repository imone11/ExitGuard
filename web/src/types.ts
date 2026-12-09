export type StatusLevel = 'ok' | 'warn' | 'risk' | 'info' | 'untested';
export type PlatformId = 'claude' | 'openai' | 'gemini';
export type AnchorMode = 'off' | 'country' | 'region' | 'city' | 'ip';

export interface BrowserSignal {
  id: string;
  label: string;
  category: 'locale' | 'network' | 'fingerprint' | 'runtime';
  value: string;
  status: StatusLevel;
  reason: string;
  feasibility: 'auto' | 'manual' | 'info';
  guidance: string;
  actionHint?: 'timezone' | 'browser' | 'firewall';
}

export interface TerminalEnvProbe {
  proxyEnv: Record<string, string>;
  gitProxy: { http: string; https: string };
  proxyChecks: Array<{ source: string; host: string; port: number; reachable: boolean; error: string; latencyMs: number }>;
  proxyEnvStatus: StatusLevel;
  proxyEnvSummary: string;
  tlsInsecure: boolean;
  customCa: string[];
  envTz: string;
  envLang: string;
  tlsEnvStatus: StatusLevel;
  tlsEnvSummary: string;
}

export interface RealBrowserAuditSnapshot {
  sampledAt: string;
  riskCount: number;
  warnCount: number;
  okCount: number;
  signals: BrowserSignal[];
}

export interface BrowserAuditResult {
  isElectronHost: boolean;
  riskCount: number;
  warnCount: number;
  okCount: number;
  signals: BrowserSignal[];
  sampledAt: string;
}

export interface ExitViewpoint {
  id: string;
  label: string;
  ok: boolean;
  ip: string;
  loc: string;
  detail: string;
}

export interface ExitInfo {
  ok: boolean;
  ip: string;
  country: string;
  countryCode: string;
  region: string;
  city: string;
  timezone: string;
  latitude?: number | null;
  longitude?: number | null;
  asn: string;
  org: string;
  restricted: boolean;
  datacenterHint: boolean;
  splitDetected?: boolean;
  viewpoints?: ExitViewpoint[];
  suggestedWindowsTz: string;
  suggestedGeoId?: number;
  source: string;
  via: string;
  latencyMs: number;
  fetchedAt: string;
  riskLevel: StatusLevel;
  assessment: string;
}

export interface ActiveProbes {
  probedAt: string;
  routeMode: string;
  proxy: {
    systemProxyEnabled: boolean;
    systemProxyServer: string;
    effectiveProxyUrl: string;
    envProxy: Record<string, string>;
  };
  tun: {
    tunDetected: boolean;
    tunReady: boolean;
    tunHasDefaultRoute: boolean;
    tunRouteMode?: string;
    adapters: Array<{ name: string; description: string; ipv4: string; ipv6: string }>;
  };
  localPorts: {
    status: StatusLevel;
    openCount: number;
    scannedCount: number;
    summary: string;
    openPorts: Array<{ port: number; hint: string; latencyMs: number }>;
  };
  ipv6: {
    status: StatusLevel;
    exposed: boolean;
    summary: string;
    results: Array<{ host: string; port: number; label: string; open: boolean; latencyMs: number; error: string }>;
  };
  udp53: {
    status: StatusLevel;
    cnResponded: boolean;
    physicalDirectLeaked?: boolean;
    splitDnsCnEgress?: boolean;
    dnsEgressIp?: string;
    anyResponded: boolean;
    summary: string;
    results: Array<{ serverIp: string; label: string; domain?: string; bindAddr?: string | null; responded: boolean; ips?: string[]; latencyMs: number; detail: string }>;
  };
  stun: {
    status: StatusLevel;
    mappedIps: string[];
    defaultMappedIps?: string[];
    physicalMappedIps?: string[];
    summary: string;
    results: Array<{ host: string; port: number; bindAddr?: string | null; scopeLabel?: string; responded: boolean; mappedIp: string | null; latencyMs: number; detail: string }>;
  };
  terminal?: TerminalEnvProbe;
  endpoints: Array<{
    id: string;
    platform: PlatformId;
    label: string;
    host: string;
    reachable: boolean;
    statusCode: number;
    latencyMs: number;
    via: string;
    status: StatusLevel;
    note: string;
  }>;
}

export interface FirewallProfilesStatus {
  checked: boolean;
  allEnabled: boolean;
  anyDisabled: boolean;
  profiles: { domain: boolean | null; private: boolean | null; public: boolean | null };
  summary: string;
}

export interface GuardRuntimeStatus {
  phase: 'ok' | 'unverified' | 'debouncing' | 'tripped' | 'recovering';
  consecutiveViolations: number;
  consecutiveCompliant: number;
  lastReason: string;
  lastCheckedAt: string | null;
  trippedAt: string | null;
  trippedReason: string;
  recoveredAt: string | null;
}

export interface JournalSummary {
  path: string;
  cleanShutdown: boolean;
  sessionPid: number;
  updatedAt: string;
  pendingCount: number;
  entries: Array<{ id: string; kind: string; createdAt: string; meta: Record<string, unknown> }>;
}

export interface CrashRecoveryNotice {
  at: string;
  previousPid: number;
  pendingKinds: string[];
  actions: string[];
  ok: boolean;
}

export interface AiDesktopApp {
  id: string;
  platform: PlatformId | 'other';
  name: string;
  executablePath: string;
}

export interface ManagedAppProcess {
  pid: number;
  ppid: number;
  name: string;
  executablePath: string;
  commandPreview: string;
  hasWindow: boolean;
  isOrphan: boolean;
  orphanReason: string;
}

export interface ManagedAppItem {
  id: string;
  name: string;
  kind: 'desktop' | 'cli';
  platform: PlatformId | 'other';
  brand: string;
  description: string;
  installed: boolean;
  executablePath: string;
  companionExes?: string[];
  firewallTargets?: string[];
  installSource: string;
  configDir: string;
  configDirExists: boolean;
  firewallSupported: boolean;
  runningCount: number;
  orphanCount: number;
  firewallRuleCount: number;
  firewallRules: string[];
  manualBlocked: boolean;
  killSwitchBlocked: boolean;
  physicalAntiDirectActive: boolean;
  defenseStatus: 'isolated' | 'anti_direct' | 'allowed';
  processes: ManagedAppProcess[];
}

export interface ManagedAppsSnapshot {
  scannedAt: string;
  summary: {
    totalApps: number;
    installedCount: number;
    desktopInstalledCount: number;
    cliInstalledCount: number;
    runningAppsCount: number;
    totalRunningProcesses: number;
    totalOrphanProcesses: number;
    totalIsolatedRules: number;
  };
  apps: ManagedAppItem[];
}

export interface PlatformPolicy {
  enabled: boolean;
  allowedCountries: string[];
  allowedIps: string[];
}

export interface PlatformEvalResult {
  platform: PlatformId;
  status: 'ok' | 'violated';
  severity: 'none' | 'drift' | 'restricted';
  actualCountry: string;
  actualIp: string;
  reason: string;
}

export interface WebhookPublicConfig {
  enabled: boolean;
  provider: 'feishu' | 'dingtalk' | 'telegram' | 'generic';
  hasUrl: boolean;
  urlPreview: string;
  hasSecret: boolean;
  encryptionMode: string;
  chatId: string;
  queueLength: number;
  lastDeliveredAt: string | null;
  lastError: string;
}

export interface AutoStartStatus {
  supported: boolean;
  enabled: boolean;
  taskName: string;
  command: string;
  expectedCommand?: string;
  pathMismatch?: boolean;
}

export interface GeoLocationOption {
  countryCode: string;
  geoId: number;
  label: string;
}

export interface SystemEnv {
  platform: string;
  osRelease: string;
  arch: string;
  hostname: string;
  nodeVersion: string;
  windowsTimezone: string;
  systemLocale: string;
  uiLocale?: string;
  homeLocation?: string;
  homeGeoId?: number | null;
  locationConsent?: string;
  ianaTimezone: string;
  isAdmin: boolean;
  firewallProfiles?: FirewallProfilesStatus;
}

export interface AppSettings {
  platforms: PlatformId[];
  monitorEnabled: boolean;
  monitorIntervalSec: number;
  autoSessionGuard?: boolean;
  persistAntiDirectOnExit?: boolean;
  keepLockOnExit: boolean;
  driftHardCut: boolean;
  failClosedRestricted?: boolean;
  driftDebounceCount?: number;
  autoRecoverOnCompliant?: boolean;
  noDirectFallback?: boolean;
  desktopNotifications?: boolean;
  firewallQuic: boolean;
  firewallIpv6: boolean;
  firewallUdpLeak: boolean;
  firewallPhysicalAntiDirect?: boolean;
  firewallPerAppBlock?: boolean;
  killGuiAppsOnTrip?: boolean;
  proxyGroupName: string;
  maskSensitiveInReport: boolean;
  anchor: {
    mode: AnchorMode;
    countryCode: string;
    region: string;
    city: string;
    ip: string;
    lockedAt: string | null;
  };
  platformPolicies?: Record<PlatformId, PlatformPolicy>;
}

export interface PersistedState {
  settings: AppSettings;
  protection: {
    active: boolean;
    activatedAt: string | null;
    hostsLocked: boolean;
    firewallRules: string[];
    originalTimezone: string | null;
    appliedTimezone: string | null;
    originalGeoId?: number | null;
    appliedGeoId?: number | null;
    originalLocationConsent?: string | null;
    locationConsentDenied?: boolean;
    managedBrowserPid: number | null;
    lastBackupId: string | null;
  };
  baseline: null | {
    capturedAt: string;
    browserRiskCount: number;
    browserWarnCount?: number;
    exitIp: string;
    exitCountry: string;
    tunReady: boolean;
    ipv6Exposed: boolean;
    udp53Leaking: boolean;
    stunMappedCount: number;
    timezone: string;
  };
  lastExit: ExitInfo | null;
  exitHistory: Array<{
    at: string;
    ip: string;
    countryCode: string;
    city: string;
    org: string;
    tunReady: boolean;
    drifted: boolean;
    triggerSource: string;
  }>;
  driftCount: number;
  tunDropCount: number;
  driftEvents?: string[];
  tunDropEvents?: string[];
  events: Array<{
    id: string;
    at: string;
    level: StatusLevel;
    category: string;
    title: string;
    detail: string;
  }>;
}

export interface LocalClientsInfo {
  scannedAt: string;
  claude: {
    cliDirExists: boolean;
    settingsExists: boolean;
    desktopInstalled: boolean;
    mcpServerCount: number;
    usesCustomBaseUrl: boolean;
    customBaseHost: string;
    hasApiKeyEnv: boolean;
    recentLogs: {
      exists: boolean;
      scannedFiles: number;
      clues: Array<{ key: string; label: string; count: number }>;
    };
  };
  openai: {
    codexDirExists: boolean;
    usesCustomBaseUrl: boolean;
    customBaseHost: string;
    hasApiKeyEnv: boolean;
  };
  gemini: {
    geminiDirExists: boolean;
    hasApiKeyEnv: boolean;
  };
  runningProcesses: Array<{ name: string; count: number }>;
}

export interface HealthReportData {
  generatedAt: string;
  summary: { total: number; riskCount: number; warnCount: number; okCount: number };
  categories: Array<{
    id: string;
    title: string;
    color: string;
    items: Array<{
      id: string;
      title: string;
      status: StatusLevel;
      summary: string;
      evidence: string;
    }>;
  }>;
}

export interface SanitizeResponse {
  ok: boolean;
  format: string;
  originalBytes: number;
  cleanedBytes: number;
  savedBytes: number;
  wipedBytes: number;
  removed: Array<{ tag: string; bytes: number; preview: string }>;
  cleanedBase64: string;
}
