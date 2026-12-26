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
  // One PhishTank record a line: its URL is the indicator, here the request the demo capture holds.
  writeFileSync(
    join(dir, 'online-valid.csv'),
    'phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n' +
      '1,http://example.com/item/2,http://www.phishtank.com/phish_detail.php?phish_id=1,2026-12-25T13:09:37+00:00,yes,2026-12-25T13:31:37+00:00,yes,Other\n',
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  writeIntelLibraries(process.argv[2]);
}
