// Pure Node.js generator for crisp 256x256 PNG and multi-frame Windows ICO (zero external dependencies)
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_DIR = path.resolve(__dirname, '..', 'electron');

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const t = Buffer.from(type, 'ascii');
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crc]);
}

function encodePng(width, height, rgba) {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const raw = Buffer.alloc((width * 4 + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (width * 4 + 1)] = 0;
    rgba.copy(raw, y * (width * 4 + 1) + 1, y * width * 4, (y + 1) * width * 4);
  }
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([sig, pngChunk('IHDR', ihdr), pngChunk('IDAT', idat), pngChunk('IEND', Buffer.alloc(0))]);
}

function renderShieldIcon(size) {
  const buf = Buffer.alloc(size * size * 4);
  const cx = size / 2;
  const cy = size / 2;

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const nx = (x - cx) / (size * 0.44);
      const ny = (y - cy) / (size * 0.44);
      const idx = (y * size + x) * 4;

      // Rounded dark square badge
      const rx = Math.abs((x - cx) / (size * 0.48));
      const ry = Math.abs((y - cy) / (size * 0.48));
      const corner = Math.max(rx - 0.68, 0) ** 2 + Math.max(ry - 0.68, 0) ** 2;
      const inBg = rx <= 1 && ry <= 1 && (rx <= 0.68 || ry <= 0.68 || corner <= 0.32 ** 2);

      if (!inBg) {
        buf[idx + 3] = 0;
        continue;
      }

      // Base dark obsidian gradient
      let r = 11 + Math.round((1 - y / size) * 14);
      let g = 18 + Math.round((1 - y / size) * 20);
      let b = 28 + Math.round((x / size) * 18);
      let a = 255;

      // Subtle emerald border glow on badge
      const nearEdge = rx > 0.92 || ry > 0.92 || (rx > 0.68 && ry > 0.68 && corner > 0.27 ** 2);
      if (nearEdge) {
        r = 16; g = 185; b = 129;
      }

      // Shield silhouette in center
      const shieldTop = -0.64;
      const shieldBottom = 0.68;
      const shieldHalfW = ny < 0.05 ? 0.58 : Math.max(0, 0.58 * (1 - ((ny - 0.05) / 0.63) ** 1.45));
      const inShield = ny >= shieldTop && ny <= shieldBottom && Math.abs(nx) <= shieldHalfW;
      const shieldBorder =
        inShield &&
        (Math.abs(Math.abs(nx) - shieldHalfW) < 0.11 ||
          Math.abs(ny - shieldTop) < 0.1 ||
          (ny > 0.56 && Math.abs(nx) < 0.14));

      if (inShield) {
        r = 14; g = 46; b = 48;
      }
      if (shieldBorder) {
        const t = Math.max(0, Math.min(1, (nx + 0.6) / 1.2));
        r = Math.round(16 * (1 - t) + 56 * t);
        g = Math.round(185 * (1 - t) + 189 * t);
        b = Math.round(129 * (1 - t) + 248 * t);
      }

      // Checkmark inside shield
      const d1 = Math.abs(ny - (nx * 0.95 + 0.18));
      const leg1 = nx >= -0.26 && nx <= -0.02 && d1 < 0.095;
      const d2 = Math.abs(ny - (-nx * 1.15 + 0.14));
      const leg2 = nx >= -0.04 && nx <= 0.30 && d2 < 0.095;
      if (inShield && (leg1 || leg2)) {
        r = 110; g = 231; b = 183;
      }

      buf[idx] = r;
      buf[idx + 1] = g;
      buf[idx + 2] = b;
      buf[idx + 3] = a;
    }
  }
  return encodePng(size, size, buf);
}

function buildIcoFromPngs(pngBuffers, sizes) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2); // ICO
  header.writeUInt16LE(pngBuffers.length, 4);

  const dirEntries = [];
  let offset = 6 + pngBuffers.length * 16;
  for (let i = 0; i < pngBuffers.length; i++) {
    const entry = Buffer.alloc(16);
    const sz = sizes[i] >= 256 ? 0 : sizes[i];
    entry[0] = sz;
    entry[1] = sz;
    entry[2] = 0;
    entry[3] = 0;
    entry.writeUInt16LE(1, 4);
    entry.writeUInt16LE(32, 6);
    entry.writeUInt32LE(pngBuffers[i].length, 8);
    entry.writeUInt32LE(offset, 12);
    dirEntries.push(entry);
    offset += pngBuffers[i].length;
  }
  return Buffer.concat([header, ...dirEntries, ...pngBuffers]);
}

fs.mkdirSync(OUT_DIR, { recursive: true });
const png256 = renderShieldIcon(256);
const png64 = renderShieldIcon(64);
const png32 = renderShieldIcon(32);
const png16 = renderShieldIcon(16);

fs.writeFileSync(path.join(OUT_DIR, 'icon.png'), png256);
fs.writeFileSync(path.join(OUT_DIR, 'icon.ico'), buildIcoFromPngs([png256, png64, png32, png16], [256, 64, 32, 16]));
console.log('[EnvGuard Workbench] Generated electron/icon.png and electron/icon.ico');
