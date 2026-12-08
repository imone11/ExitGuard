const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('envguardDesktop', {
  isDesktop: true,
  getInfo: () => ipcRenderer.invoke('desktop:info'),
  relaunchAsAdmin: () => ipcRenderer.invoke('desktop:relaunch-admin'),
  openInBrowser: () => ipcRenderer.invoke('desktop:open-in-browser')
});
