export const BYTES_PER_ROW = 16;

export interface HexRow {
  offset: number;
  bytes: number[];
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const length = clean.length / 2;
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function hexRows(bytes: Uint8Array): HexRow[] {
  const rows: HexRow[] = [];
  for (let offset = 0; offset < bytes.length; offset += BYTES_PER_ROW) {
    rows.push({ offset, bytes: Array.from(bytes.slice(offset, offset + BYTES_PER_ROW)) });
  }
  return rows;
}

export function byteHex(byte: number): string {
  return byte.toString(16).padStart(2, '0');
}

export function byteAscii(byte: number): string {
  return byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.';
}

export function byteOffsetOf(rowIndex: number, column: number): number {
  return rowIndex * BYTES_PER_ROW + column;
}
