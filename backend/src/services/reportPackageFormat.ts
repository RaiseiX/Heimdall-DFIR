const zlib = require('zlib') as { crc32(data: Buffer, value?: number): number };

export interface ZipEntry { name: string; size: number; crc: number }
export interface ZipLayout { headers: Buffer[]; trailer: Buffer; totalSize: number }

const ENTRY_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const ZIP32_MAX = 0xffffffff;
const ZIP_VERSION = 20;
// 1980-01-01 00:00, the earliest date the format can hold: a fixed date keeps the archive reproducible.
const DOS_DATE = 0x0021;

export const crc32Of = (data: Buffer, value = 0): number => zlib.crc32(data, value);

function commonFields({ name, size, crc }: ZipEntry): Buffer {
  const fields = Buffer.alloc(26);
  fields.writeUInt16LE(ZIP_VERSION, 0);
  fields.writeUInt16LE(DOS_DATE, 8);
  fields.writeUInt32LE(crc, 10);
  fields.writeUInt32LE(size, 14);
  fields.writeUInt32LE(size, 18);
  fields.writeUInt16LE(name.length, 22);
  return fields;
}

// Entries are stored uncompressed, so the PDF can be streamed between its header and the next one.
export function zipLayout(entries: ZipEntry[]): ZipLayout {
  const names = new Set<string>();
  const headers: Buffer[] = [];
  const directory: Buffer[] = [];
  let offset = 0;
  for (const entry of entries) {
    if (!ENTRY_NAME_RE.test(entry.name) || names.has(entry.name)) throw new Error('Invalid package entry name');
    names.add(entry.name);
    const name = Buffer.from(entry.name, 'ascii');
    const common = commonFields({ ...entry, size: Math.min(entry.size, ZIP32_MAX) });
    const header = Buffer.concat([Buffer.from('504b0304', 'hex'), common, name]);
    const tail = Buffer.alloc(14);
    tail.writeUInt32LE(offset, 10);
    directory.push(Buffer.from('504b01021400', 'hex'), common, tail, name);
    headers.push(header);
    offset += header.length + entry.size;
    if (offset > ZIP32_MAX) throw new Error('Package too large');
  }
  const central = Buffer.concat(directory);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(central.length, 12);
  end.writeUInt32LE(offset, 16);
  const trailer = Buffer.concat([central, end]);
  return { headers, trailer, totalSize: offset + trailer.length };
}

export function checksums(files: { name: string; sha256: string }[]): string {
  return files.map(({ name, sha256 }) => `${sha256}  ${name}\n`).join('');
}

export function csvCell(value: unknown): string {
  if (value === null || value === undefined) return '';
  let text = String(value);
  // Spreadsheets run a cell starting with one of these as a formula.
  if (typeof value === 'string' && /^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}
