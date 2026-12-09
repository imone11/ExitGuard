const { app, BrowserWindow, Tray, Menu, Notification, nativeImage, ipcMain, shell } = require('electron');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { spawn } = require('node:child_process');

if (process.platform === 'win32') {
  // Register explicit AUMID so Windows WinRT Toast notifications are never silently dropped
  app.setAppUserModelId('com.exitguard.app');
}

let mainWindow = null;
let tray = null;
let serverHandle = null;
let isQuitting = false;
let hasShownTrayHint = false;
let latestStatus = {
  phase: 'ok',
  hostsLocked: false,
  tunUp: true,
  exitCountry: '',
  exitIpMasked: '',
  activeRulesCount: 0,
  lastReason: '',
  protectionActive: false,
  persistAntiDirectOnExit: true
};

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

function getIconPath(ext = 'png') {
  return path.join(__dirname, `icon.${ext}`);
}

function getLaunchExecutablePath() {
  const portableExe = process.env.PORTABLE_EXECUTABLE_FILE;
  if (portableExe && typeof portableExe === 'string' && portableExe.trim()) {
    return portableExe.trim();
  }
  return process.execPath;
}

function relaunchAsAdmin() {
  if (process.platform !== 'win32') return;
  const exePath = getLaunchExecutablePath();
  const isPortableOrPackaged = app.isPackaged || Boolean(process.env.PORTABLE_EXECUTABLE_FILE);
  const args = isPortableOrPackaged ? [] : [app.getAppPath()];
  const argList = args.length > 0 ? `-ArgumentList '${args.map((a) => a.replace(/'/g, "''")).join("','")}'` : '';
  const psCmd = `Start-Process -FilePath '${exePath.replace(/'/g, "''")}' ${argList} -Verb RunAs`;
  if (typeof app.releaseSingleInstanceLock === 'function') {
    app.releaseSingleInstanceLock();
  }
  spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psCmd], {
    detached: true,
    stdio: 'ignore',
    windowsHide: true
  }).unref();
  isQuitting = true;
  app.quit();
}

function showDesktopToast({ title, body, level = 'info' }) {
  try {
    if (!Notification.isSupported()) return;
    const n = new Notification({
      title: title || 'ExitGuard 出口卫士',
      body: body || '',
      icon: getIconPath('png'),
      urgency: level === 'risk' ? 'critical' : 'normal'
    });
    n.on('click', () => {
      if (mainWindow) {
        if (mainWindow.isMinimized()) mainWindow.restore();
        mainWindow.show();
        mainWindow.focus();
      }
    });
    n.show();
  } catch {
    // ignore toast failure on restricted systems
  }
}

function formatTrayStatusLabel(status) {
  if (status.hostsLocked) return '状态：已触发硬熔断锁定';
  if (status.phase === 'debouncing') return '状态：出口异常防抖观察中';
  if (status.phase === 'recovering') return '状态：出口恢复确认中';
  if (status.phase === 'unverified') return '状态：出口暂未验证 (unverified)';
  if (!status.tunUp) return '状态：未检测到 TUN 虚拟网卡';
  const region = status.exitCountry ? ` (${status.exitCountry}${status.exitIpMasked ? ` · ${status.exitIpMasked}` : ''})` : '';
  return `状态：安全守护中${region}`;
}

let lastTrayBadgeKey = '';
const trayIconCache = new Map();

function getTrayBadgeColor(status) {
  if (status.hostsLocked || status.phase === 'tripped') return { key: 'risk', r: 239, g: 68, b: 68 };
  if (!status.tunUp || status.phase === 'debouncing' || status.phase === 'unverified' || status.phase === 'recovering') {
    return { key: 'warn', r: 245, g: 158, b: 11 };
  }
  return { key: 'ok', r: 16, g: 185, b: 129 };
}

function buildTrayIconWithStatusDot(status) {
  const badge = getTrayBadgeColor(status);
  if (trayIconCache.has(badge.key)) return trayIconCache.get(badge.key);
  const base = nativeImage.createFromPath(getIconPath('png')).resize({ width: 32, height: 32 });
  try {
    const size = base.getSize();
    const bitmap = Buffer.from(base.toBitmap());
    if (bitmap.length === size.width * size.height * 4) {
      const cx = size.width - 7;
      const cy = size.height - 7;
      const rInner = 4.6;
      const rOuter = 6.2;
      for (let y = Math.max(0, cy - 7); y < size.height; y++) {
        for (let x = Math.max(0, cx - 7); x < size.width; x++) {
          const dist = Math.hypot(x - cx, y - cy);
          if (dist > rOuter) continue;
          const idx = (y * size.width + x) * 4;
          if (dist <= rInner) {
            // Electron Windows bitmap layout is BGRA
            bitmap[idx] = badge.b;
            bitmap[idx + 1] = badge.g;
            bitmap[idx + 2] = badge.r;
            bitmap[idx + 3] = 255;
          } else {
            bitmap[idx] = 17;
            bitmap[idx + 1] = 12;
            bitmap[idx + 2] = 9;
            bitmap[idx + 3] = 255;
          }
        }
      }
      const composed = nativeImage.createFromBitmap(bitmap, size).resize({ width: 16, height: 16 });
      trayIconCache.set(badge.key, composed);
      return composed;
    }
  } catch {
    // fallback to base icon
  }
  const fallback = base.resize({ width: 16, height: 16 });
  trayIconCache.set(badge.key, fallback);
  return fallback;
}

function updateTrayUI(status = latestStatus) {
  latestStatus = { ...latestStatus, ...status };
  if (!tray) return;

  const badgeKey = getTrayBadgeColor(latestStatus).key;
  if (badgeKey !== lastTrayBadgeKey) {
    lastTrayBadgeKey = badgeKey;
    try {
      tray.setImage(buildTrayIconWithStatusDot(latestStatus));
    } catch {
      // ignore tray icon update error
    }
  }

  const statusLine = formatTrayStatusLabel(latestStatus);
  tray.setToolTip(`ExitGuard 出口卫士\n${statusLine}`);

  const menu = Menu.buildFromTemplate([
    { label: statusLine, enabled: false },
    { type: 'separator' },
    {
      label: '显示主窗口',
      click: () => {
        if (mainWindow) {
          if (mainWindow.isMinimized()) mainWindow.restore();
          mainWindow.show();
          mainWindow.focus();
        }
      }
    },
    {
      label: '立即复检出口',
      click: () => {
        serverHandle?.actions?.checkExitNow?.().catch(() => {});
      }
    },
    {
      label: latestStatus.hostsLocked ? '解除熔断锁定 & 恢复网络（推荐）' : '一键零残留恢复网络 (--restore)',
      click: () => {
        serverHandle?.actions?.emergencyRestore?.().catch(() => {});
      }
    },
    {
      label: '在浏览器中打开本地面板',
      click: () => {
        if (serverHandle?.url) shell.openExternal(serverHandle.url);
      }
    },
    { type: 'separator' },
    {
      label: '以管理员身份重启（防火墙/hosts/时区）',
      click: () => relaunchAsAdmin()
    },
    { type: 'separator' },
    {
      label: latestStatus.persistAntiDirectOnExit ? '退出 ExitGuard（保留开机防直连）' : '退出 ExitGuard（自动清理规则）',
      click: () => {
        isQuitting = true;
        app.quit();
      }
    }
  ]);

  tray.setContextMenu(menu);
}

function createTray() {
  tray = new Tray(buildTrayIconWithStatusDot(latestStatus));
  lastTrayBadgeKey = getTrayBadgeColor(latestStatus).key;
  updateTrayUI(latestStatus);
  tray.on('double-click', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.show();
      mainWindow.focus();
    }
  });
}

async function createMainWindow(url) {
  mainWindow = new BrowserWindow({
    width: 1360,
    height: 860,
    minWidth: 1024,
    minHeight: 680,
    title: 'ExitGuard — 出口卫士',
    backgroundColor: '#090c11',
    icon: getIconPath('png'),
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });

  mainWindow.once('ready-to-show', () => {
    const startMinimized = process.argv.includes('--autostart');
    if (!startMinimized) {
      mainWindow.show();
    }
  });

  mainWindow.on('close', (event) => {
    if (!isQuitting) {
      event.preventDefault();
      mainWindow.hide();
      if (tray && !hasShownTrayHint && process.platform === 'win32') {
        hasShownTrayHint = true;
        tray.displayBalloon({
          title: 'ExitGuard 已最小化到托盘',
          content: '后台出口监测保持运行。右键托盘图标可重新打开或彻底退出。'
        });
      }
    }
  });

  mainWindow.webContents.setWindowOpenHandler(({ url: target }) => {
    try {
      const parsed = new URL(target);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        shell.openExternal(target);
      }
    } catch {
      // ignore invalid external URL
    }
    return { action: 'deny' };
  });

  mainWindow.webContents.on('will-navigate', (event, target) => {
    try {
      const baseOrigin = new URL(url).origin;
      if (new URL(target).origin !== baseOrigin) {
        event.preventDefault();
      }
    } catch {
      event.preventDefault();
    }
  });

  await mainWindow.loadURL(url);
}

ipcMain.handle('desktop:relaunch-admin', () => {
  relaunchAsAdmin();
  return { ok: true };
});

ipcMain.handle('desktop:open-in-browser', () => {
  if (serverHandle?.url) {
    shell.openExternal(serverHandle.url);
    return { ok: true, url: serverHandle.url };
  }
  return { ok: false };
});

ipcMain.handle('desktop:info', () => ({
  isDesktop: true,
  isPackaged: app.isPackaged,
  version: app.getVersion(),
  userDataDir: app.getPath('userData'),
  executablePath: getLaunchExecutablePath(),
  serverUrl: serverHandle?.url || ''
}));

app.whenReady().then(async () => {
  // Store persistent data and backups in userData when packaged so EXE can run from any folder
  if (app.isPackaged) {
    process.env.ENVGUARD_DATA_DIR = path.join(app.getPath('userData'), 'data');
    process.env.EXITGUARD_EXE_PATH = getLaunchExecutablePath();
  }

  const serverEntryUrl = pathToFileURL(path.join(__dirname, '..', 'server', 'index.mjs')).href;
  const { startEnvGuardServer } = await import(serverEntryUrl);
  serverHandle = await startEnvGuardServer({
    port: 3880,
    openBrowser: false,
    onAlert: (alert) => showDesktopToast(alert),
    onStatusChange: (status) => updateTrayUI(status)
  });

  createTray();
  if (serverHandle?.actions?.getStatus) {
    updateTrayUI(serverHandle.actions.getStatus());
  }
  await createMainWindow(serverHandle.url);
});

let cleanedUpOnQuit = false;
app.on('before-quit', (event) => {
  isQuitting = true;
  if (!cleanedUpOnQuit && serverHandle) {
    event.preventDefault();
    cleanedUpOnQuit = true;
    const handle = serverHandle;
    serverHandle = null;
    handle
      .stop()
      .catch(() => {})
      .finally(() => {
        app.exit(0);
      });
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin' && isQuitting) {
    app.quit();
  }
});
