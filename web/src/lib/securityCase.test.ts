import { describe, expect, it } from 'vitest';
import { auditActionColor, auditActionLabel } from './security';

describe('security case helpers', () => {
  it('labels audit actions with prototype-safe fallbacks', () => {
    expect(auditActionLabel('triage')).toBe('研判更新');
    expect(auditActionLabel('suppression.create')).toBe('添加抑制');
    expect(auditActionLabel('suppression.delete')).toBe('删除抑制');
    expect(auditActionLabel('case.create')).toBe('创建案件');
    expect(auditActionLabel('case.delete')).toBe('删除案件');
    expect(auditActionLabel('')).toBe('—');
    expect(auditActionLabel('custom')).toBe('custom');
    expect(auditActionLabel('constructor')).toBe('constructor');
    expect(auditActionColor('triage')).toBe('blue');
    expect(auditActionColor('case.create')).toBe('green');
    expect(auditActionColor('constructor')).toBe('default');
    expect(auditActionLabel('triage', 'en')).toBe('Triage Updated');
    expect(auditActionLabel('suppression.create', 'en')).toBe('Suppression Added');
    expect(auditActionLabel('case.delete', 'en')).toBe('Case Deleted');
  });
});
