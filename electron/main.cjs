const { app, BrowserWindow, Tray, Menu, nativeImage, ipcMain, shell } = require('electron');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { spawn } = require('node:child_process');

let mainWindow = null;
let tray = null;
let serverHandle = null;
let isQuitting = false;
let hasShownTrayHint = false;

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

function relaunchAsAdmin() {
  if (process.platform !== 'win32') return;
  const exePath = process.execPath;
  const args = app.isPackaged ? [] : [app.getAppPath()];
  const argList = args.length > 0 ? `-ArgumentList '${args.map((a) => a.replace(/'/g, "''")).join("','")}'` : '';
  const psCmd = `Start-Process -FilePath '${exePath.replace(/'/g, "''")}' ${argList} -Verb RunAs`;
  spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psCmd], {
    detached: true,
    stdio: 'ignore',
    windowsHide: true
  }).unref();
  isQuitting = true;
  app.quit();
}

function createTray() {
  const icon = nativeImage.createFromPath(getIconPath('png'));
  tray = new Tray(icon.resize({ width: 16, height: 16 }));
  tray.setToolTip('ExitGuard 出口卫士 — 电脑终端与网络出口防护');

  const menu = Menu.buildFromTemplate([
    {
      label: '显示主窗口',
      click: () => {
        if (mainWindow) {
          mainWindow.show();
          mainWindow.focus();
        }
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
      label: '退出 ExitGuard',
      click: () => {
        isQuitting = true;
        app.quit();
      }
    }
  ]);

  tray.setContextMenu(menu);
  tray.on('double-click', () => {
    if (mainWindow) {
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
    mainWindow.show();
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
    shell.openExternal(target);
    return { action: 'deny' };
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
  serverUrl: serverHandle?.url || ''
}));

app.whenReady().then(async () => {
  // Store persistent data and backups in userData when packaged so EXE can run from any folder
  if (app.isPackaged) {
    process.env.ENVGUARD_DATA_DIR = path.join(app.getPath('userData'), 'data');
  }

  const serverEntryUrl = pathToFileURL(path.join(__dirname, '..', 'server', 'index.mjs')).href;
  const { startEnvGuardServer } = await import(serverEntryUrl);
  serverHandle = await startEnvGuardServer({ port: 3880, openBrowser: false });

  createTray();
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
