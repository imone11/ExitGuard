import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

const server = spawn(process.execPath, ['server/index.mjs'], {
  cwd: rootDir,
  env: { ...process.env, EXITGUARD_ALLOW_VITE_DEV: '1' },
  stdio: 'inherit'
});

const viteBin = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const web = spawn(viteBin, ['run', 'dev:web'], {
  cwd: rootDir,
  stdio: 'inherit'
});

function cleanup() {
  server.kill();
  web.kill();
  process.exit(0);
}

process.on('SIGINT', cleanup);
process.on('SIGTERM', cleanup);
server.on('exit', () => { web.kill(); process.exit(0); });
web.on('exit', () => { server.kill(); process.exit(0); });
