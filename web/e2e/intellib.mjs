// Writes the threat intel libraries the server under test reads when it starts: run from anywhere with the directory to
// write as the first argument, after "cd web".
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { buildMMDBASN, buildMMDBCountry } from './fixtures.ts';

export function writeIntelLibraries(dir) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'GeoLite2-Country.mmdb'), buildMMDBCountry());
  writeFileSync(join(dir, 'GeoLite2-ASN.mmdb'), buildMMDBASN());
  writeFileSync(join(dir, 'allowlist.txt'), '10.0.0.1\n');
  writeFileSync(join(dir, 'geoip.txt'), '8.8.8.0/24,United States,US,AS15169,Google LLC\n');
  // One line in the shape cybercrime-tracker lists C2 addresses: the host is an indicator, the path a URL.
  writeFileSync(join(dir, 'all.php'), 'example.com/panel/login.php\n');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  writeIntelLibraries(process.argv[2]);
}
