import { describe, expect, it } from 'vitest';
import type { IntelIndicator } from '../api/types';
import {
  indicatorGeoText,
  intelKindColor,
  intelKindLabel,
  intelKindOptions,
  intelLevelColor,
  intelLevelLabel,
  intelLevelOptions,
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
  });

  it('maps colors and formats geo text', () => {
    expect(intelKindColor('ip')).toBe('blue');
    expect(intelKindColor('nope')).toBe('default');
    expect(intelLevelColor('critical')).toBe('magenta');
    expect(intelLevelColor('nope')).toBe('default');
    expect(indicatorGeoText(indicator)).toBe('United States · AS15169 · Google LLC');
    expect(indicatorGeoText({ ...indicator, country: '', asn: '', org: '' })).toBe('—');
  });
});
