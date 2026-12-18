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
