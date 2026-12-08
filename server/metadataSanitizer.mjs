// Pure Node.js binary metadata sanitizer for PNG, JPEG, and PDF (zero native dependencies)

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_STRIP_CHUNKS = new Set(['tEXt', 'zTXt', 'iTXt', 'eXIf', 'tIME', 'pHYs']);

export function sanitizePng(buffer) {
  if (buffer.length < 8 || !buffer.subarray(0, 8).equals(PNG_SIGNATURE)) {
    throw new Error('无效的 PNG 文件头');
  }
  const kept = [PNG_SIGNATURE];
  const removed = [];
  let offset = 8;

  while (offset + 12 <= buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.subarray(offset + 4, offset + 8).toString('ascii');
    const chunkTotal = 12 + length;
    if (offset + chunkTotal > buffer.length) {
      throw new Error('PNG Chunk 长度异常或文件不完整');
    }

    if (PNG_STRIP_CHUNKS.has(type)) {
      let preview = '';
      if (type === 'tEXt' || type === 'iTXt') {
        preview = buffer.subarray(offset + 8, offset + 8 + Math.min(length, 48)).toString('utf8').replace(/[\x00-\x1f]+/g, ' ');
      }
      removed.push({ tag: `PNG:${type}`, bytes: chunkTotal, preview });
    } else {
      kept.push(buffer.subarray(offset, offset + chunkTotal));
    }

    offset += chunkTotal;
    if (type === 'IEND') break;
  }

  const output = Buffer.concat(kept);
  return {
    format: 'PNG',
    originalBytes: buffer.length,
    cleanedBytes: output.length,
    savedBytes: buffer.length - output.length,
    removed,
    output
  };
}

export function sanitizeJpeg(buffer) {
  if (buffer.length < 4 || buffer[0] !== 0xff || buffer[1] !== 0xd8) {
    throw new Error('无效的 JPEG 文件头');
  }

  const kept = [buffer.subarray(0, 2)]; // SOI
  const removed = [];
  let offset = 2;

  while (offset < buffer.length) {
    if (buffer[offset] !== 0xff) {
      // Unexpected byte, copy remainder safely
      kept.push(buffer.subarray(offset));
      break;
    }

    // Skip fill 0xFF bytes
    while (offset + 1 < buffer.length && buffer[offset + 1] === 0xff) {
      offset++;
    }
    if (offset + 1 >= buffer.length) break;

    const marker = buffer[offset + 1];

    // SOS (0xDA) starts entropy-coded image stream until EOI (0xD9) -> copy rest verbatim
    if (marker === 0xda) {
      kept.push(buffer.subarray(offset));
      break;
    }
    // EOI (0xD9) or standalone RST/TEM markers
    if (marker === 0xd9 || (marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      kept.push(buffer.subarray(offset, offset + 2));
      offset += 2;
      continue;
    }

    if (offset + 4 > buffer.length) break;
    const segLen = buffer.readUInt16BE(offset + 2);
    const totalLen = 2 + segLen;
    if (offset + totalLen > buffer.length) {
      kept.push(buffer.subarray(offset));
      break;
    }

    // Strip APP1 (EXIF/XMP), APP12 (Ducky), APP13 (IPTC/Photoshop), APP14 optional kept, COM (0xFE)
    const isApp1 = marker === 0xe1;
    const isApp12 = marker === 0xec;
    const isApp13 = marker === 0xed;
    const isCom = marker === 0xfe;

    if (isApp1 || isApp12 || isApp13 || isCom) {
      const headerSlice = buffer.subarray(offset + 4, Math.min(offset + 4 + 28, offset + totalLen)).toString('ascii').replace(/[^\x20-\x7e]/g, '');
      const label = isApp1
        ? headerSlice.includes('Exif') ? 'JPEG:EXIF (APP1)' : headerSlice.includes('xap') || headerSlice.includes('adobe') ? 'JPEG:XMP (APP1)' : 'JPEG:APP1'
        : isApp13
          ? 'JPEG:IPTC/Photoshop (APP13)'
          : isCom
            ? 'JPEG:Comment (COM)'
            : 'JPEG:APP12';
      removed.push({ tag: label, bytes: totalLen, preview: headerSlice.slice(0, 40) });
    } else {
      kept.push(buffer.subarray(offset, offset + totalLen));
    }

    offset += totalLen;
  }

  const output = Buffer.concat(kept);
  return {
    format: 'JPEG',
    originalBytes: buffer.length,
    cleanedBytes: output.length,
    savedBytes: buffer.length - output.length,
    removed,
    output
  };
}

export function sanitizePdf(buffer) {
  if (buffer.length < 5 || buffer.subarray(0, 5).toString('ascii') !== '%PDF-') {
    throw new Error('无效的 PDF 文件头');
  }

  // Use latin1 1:1 byte-preserving string view and replace sensitive values with same-length spaces so PDF xref byte offsets remain 100% intact!
  let text = buffer.toString('latin1');
  const removed = [];

  const infoKeys = ['Author', 'Creator', 'Producer', 'Title', 'Subject', 'Keywords', 'CreationDate', 'ModDate', 'Trapped'];

  for (const key of infoKeys) {
    // Match /Key (literal string) or /Key <hex string>
    const literalRe = new RegExp(`(\\/${key}\\s*)\\(((?:\\\\.|[^\\\\)])*)\\)`, 'g');
    text = text.replace(literalRe, (full, prefix, inner) => {
      if (inner.trim().length === 0) return full;
      removed.push({ tag: `PDF:/${key}`, bytes: inner.length, preview: inner.slice(0, 40) });
      return `${prefix}(${' '.repeat(inner.length)})`;
    });

    const hexRe = new RegExp(`(\\/${key}\\s*)<([0-9a-fA-F\\s]+)>`, 'g');
    text = text.replace(hexRe, (full, prefix, inner) => {
      if (inner.trim().length === 0) return full;
      removed.push({ tag: `PDF:/${key} (hex)`, bytes: inner.length, preview: `<${inner.slice(0, 24)}...>` });
      return `${prefix}<${' '.repeat(inner.length)}>`;
    });
  }

  // Blank out XMP metadata packet payload in-place with same byte length
  const xmpRe = /(<x:xmpmeta[\s\S]*?<\/x:xmpmeta>)/g;
  text = text.replace(xmpRe, (match) => {
    removed.push({ tag: 'PDF:XMP Metadata Stream', bytes: match.length, preview: 'XMP XML packet wiped in-place' });
    return ' '.repeat(match.length);
  });

  const output = Buffer.from(text, 'latin1');
  return {
    format: 'PDF',
    originalBytes: buffer.length,
    cleanedBytes: output.length,
    savedBytes: 0, // In-place offset-safe scrub preserves PDF xref integrity
    wipedBytes: removed.reduce((sum, r) => sum + r.bytes, 0),
    removed,
    output
  };
}

export function sanitizeBufferByName(buffer, fileName = '') {
  const lower = fileName.toLowerCase();
  if (lower.endsWith('.png') || (buffer.length >= 8 && buffer.subarray(0, 8).equals(PNG_SIGNATURE))) {
    return sanitizePng(buffer);
  }
  if (lower.endsWith('.jpg') || lower.endsWith('.jpeg') || (buffer.length >= 2 && buffer[0] === 0xff && buffer[1] === 0xd8)) {
    return sanitizeJpeg(buffer);
  }
  if (lower.endsWith('.pdf') || buffer.subarray(0, 5).toString('ascii') === '%PDF-') {
    return sanitizePdf(buffer);
  }
  throw new Error('仅支持 PNG、JPEG (.jpg/.jpeg) 与 PDF 文件');
}
