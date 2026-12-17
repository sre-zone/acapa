import type { Capture } from '../api/types';

export interface CaptureSwitchOption {
  value: number;
  label: string;
}

export function switchCapturePath(pathname: string, currentId: number, nextId: number): string {
  const prefix = `/captures/${currentId}/`;
  if (pathname.startsWith(prefix)) {
    return `/captures/${nextId}/${pathname.slice(prefix.length)}`;
  }
  return `/captures/${nextId}/overview`;
}

export function captureSwitchOptions(current: Capture, captures: Capture[]): CaptureSwitchOption[] {
  const seen = new Set<number>();
  const options: CaptureSwitchOption[] = [];
  for (const capture of [current, ...captures]) {
    if (seen.has(capture.id)) continue;
    seen.add(capture.id);
    options.push({ value: capture.id, label: `${capture.name} · #${capture.id}` });
  }
  return options;
}
