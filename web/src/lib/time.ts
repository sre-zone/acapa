function pad(value: number, width: number): string {
  return String(value).padStart(width, '0');
}

const RFC3339_NANO = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:Z|[+-]\d{2}:\d{2})$/;

export function rfc3339ToNs(text: string): bigint {
  const match = RFC3339_NANO.exec(text);
  if (!match) throw new Error(`invalid timestamp ${text}`);
  const [, y, mo, d, h, mi, s, frac = ''] = match;
  const ms = Date.UTC(Number(y), Number(mo) - 1, Number(d), Number(h), Number(mi), Number(s));
  const offset = /[+-]\d{2}:\d{2}$/.test(text) ? parseOffsetMs(text.slice(-6)) : 0;
  const nanos = BigInt(frac.padEnd(9, '0'));
  return BigInt(ms - offset) * 1_000_000n + nanos;
}

function parseOffsetMs(zone: string): number {
  const sign = zone.startsWith('-') ? -1 : 1;
  const hours = Number(zone.slice(1, 3));
  const minutes = Number(zone.slice(4, 6));
  return sign * (hours * 60 + minutes) * 60 * 1000;
}

export function formatRelativeNs(ns: bigint, baseNs: bigint): string {
  const diff = ns - baseNs;
  const sign = diff < 0n ? '-' : '';
  const abs = diff < 0n ? -diff : diff;
  const seconds = abs / 1_000_000_000n;
  const frac = abs % 1_000_000_000n;
  return `${sign}${seconds}.${pad(Number(frac / 1_000n), 6)}`;
}

function divModNs(ns: bigint): { sec: bigint; frac: bigint } {
  let sec = ns / 1_000_000_000n;
  let frac = ns % 1_000_000_000n;
  if (frac < 0n) {
    frac += 1_000_000_000n;
    sec -= 1n;
  }
  return { sec, frac };
}

export function formatAbsoluteNs(ns: bigint): string {
  const { sec, frac } = divModNs(ns);
  const date = new Date(Number(sec) * 1000 + Number(frac / 1_000_000n));
  const micros = Number(frac / 1_000n);
  return `${date.getFullYear()}-${pad(date.getMonth() + 1, 2)}-${pad(date.getDate(), 2)} ${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}.${pad(micros, 6)}`;
}

export function formatLocalDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return `${date.getFullYear()}-${pad(date.getMonth() + 1, 2)}-${pad(date.getDate(), 2)} ${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}`;
}

export function formatAxisTime(ns: bigint): string {
  const { sec, frac } = divModNs(ns);
  const date = new Date(Number(sec) * 1000 + Number(frac / 1_000_000n));
  return `${pad(date.getHours(), 2)}:${pad(date.getMinutes(), 2)}:${pad(date.getSeconds(), 2)}`;
}

export function nsToRfc3339(ns: bigint): string {
  const { sec, frac } = divModNs(ns);
  const date = new Date(Number(sec) * 1000);
  const datePart = `${pad(date.getUTCFullYear(), 4)}-${pad(date.getUTCMonth() + 1, 2)}-${pad(date.getUTCDate(), 2)}`;
  const timePart = `${pad(date.getUTCHours(), 2)}:${pad(date.getUTCMinutes(), 2)}:${pad(date.getUTCSeconds(), 2)}`;
  const fraction = pad(Number(frac), 9).replace(/0+$/, '');
  return `${datePart}T${timePart}${fraction ? `.${fraction}` : ''}Z`;
}
