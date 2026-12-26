import { describe, expect, it } from 'vitest';
import type { IntelIndicator, IntelLibraryState } from '../api/types';
import {
  INTEL_LIBRARY_DOWNLOADS,
  indicatorGeoText,
  intelLibraryIssues,
  intelLibraryLabel,
  intelKindColor,
  intelKindLabel,
  intelKindOptions,
  intelLevelColor,
  intelLevelLabel,
  intelLevelOptions,
  intelVerdictColor,
  intelVerdictLabel,
  intelVerdictOptions,
} from './intel';

const indicator: IntelIndicator = {
  value: '8.8.8.8',
  kind: 'ip',
  sources: ['host'],
  level: 'critical',
  score: 100,
  confidence: 95,
  signals: [],
  techniques: [],
  country: 'United States',
  country_code: 'US',
  asn: 'AS15169',
  org: 'Google LLC',
  internal: false,
  allowlisted: false,
  local_match: true,
  local_note: 'ip:8.8.8.8',
  verdict: '',
  verdict_note: '',
  external_urls: [],
};

describe('intel helpers', () => {
  it('localizes kinds and levels', () => {
    expect(intelKindLabel('domain', 'zh')).toBe('域名');
    expect(intelKindLabel('domain', 'en')).toBe('Domain');
    expect(intelKindLabel('unknown', 'zh')).toBe('unknown');
    expect(intelKindLabel('', 'zh')).toBe('—');
    expect(intelLevelLabel('critical', 'zh')).toBe('严重');
    expect(intelLevelLabel('allow', 'en')).toBe('Allowlisted');
    expect(intelKindOptions('en').map((item) => item.value)).toContain('ja4');
    expect(intelLevelOptions('zh').map((item) => item.value)).toContain('internal');
    expect(intelLevelLabel('benign', 'zh')).toBe('良性');
    expect(intelLevelLabel('benign', 'en')).toBe('Benign');
    expect(intelVerdictLabel('malicious', 'zh')).toBe('恶意');
    expect(intelVerdictLabel('suspicious', 'en')).toBe('Suspicious');
    expect(intelVerdictLabel('', 'zh')).toBe('无裁决');
    expect(intelVerdictOptions('zh').map((item) => item.value)).toEqual(['', 'benign', 'suspicious', 'malicious']);
  });

  it('maps colors and formats geo text', () => {
    expect(intelKindColor('ip')).toBe('blue');
    expect(intelKindColor('nope')).toBe('default');
    expect(intelLevelColor('critical')).toBe('magenta');
    expect(intelLevelColor('nope')).toBe('default');
    expect(intelLevelColor('benign')).toBe('lime');
    expect(intelVerdictColor('benign')).toBe('green');
    expect(intelVerdictColor('nope')).toBe('default');
    expect(indicatorGeoText(indicator)).toBe('United States · AS15169 · Google LLC');
    expect(indicatorGeoText({ ...indicator, country: '', asn: '', org: '' })).toBe('—');
  });
});

describe('threat intel library prompts', () => {
  const library = (name: IntelLibraryState['name'], state: IntelLibraryState['state']): IntelLibraryState => ({
    name, state, files: [], entries: 0, error: '', built_at: null,
  });

  it('names the libraries the page needs and where their files come from', () => {
    expect(intelLibraryLabel('country')).toBe('GeoIP 国家库');
    expect(intelLibraryLabel('asn', 'en')).toBe('GeoIP ASN database');
    expect(intelLibraryLabel('ioc', 'en')).toBe('IoC library');
    expect(INTEL_LIBRARY_DOWNLOADS.country).toEqual({
      url: 'https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-Country.mmdb',
      filename: 'GeoLite2-Country.mmdb',
    });
    expect(INTEL_LIBRARY_DOWNLOADS.asn.url).toBe('https://raw.githubusercontent.com/Loyalsoldier/geoip/release/GeoLite2-ASN.mmdb');
    expect(INTEL_LIBRARY_DOWNLOADS.ioc).toEqual({ url: 'https://data.phishtank.com/data/online-valid.csv', filename: 'online-valid.csv' });
  });

  it('lists the needed libraries that are missing, empty or invalid, in a fixed order', () => {
    const status = {
      dir: '/opt/acapa/data/lib',
      libraries: [library('ioc', 'ready'), library('country', 'empty'), library('asn', 'invalid'), library('allowlist', 'missing')],
    };
    const issues = intelLibraryIssues(status);
    expect(issues.map((lib) => lib.name)).toEqual(['country', 'asn']);
    // The allowlist and the GeoIP list are optional: nothing is asked for them.
    expect(intelLibraryIssues({ dir: '', libraries: [library('allowlist', 'missing'), library('geoip', 'missing')] })).toEqual([]);
    expect(intelLibraryIssues(undefined)).toEqual([]);
  });
});

