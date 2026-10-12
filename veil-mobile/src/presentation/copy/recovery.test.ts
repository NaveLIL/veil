import {expect, it} from '@jest/globals';
import {recoveryNoticeCopy} from './recovery';

it('translates known public cancellation while preserving destruction instructions and the English contract text', () => {
  const notice = 'Setup was cancelled. If a new recovery phrase was shown, it was not committed and must be destroyed before trying again.';
  expect(recoveryNoticeCopy(notice, 'ru')).toBe('Настройка отменена. Если была показана новая фраза восстановления, она не сохранена и должна быть уничтожена перед новой попыткой.');
  expect(recoveryNoticeCopy(notice, 'en')).toBe(notice);
});

it('never reflects an unrecognized diagnostic or makes a false rollback instruction', () => {
  for (const locale of ['ru','en'] as const) {
    const output = recoveryNoticeCopy('synthetic private diagnostic', locale);
    expect(output).not.toContain('synthetic private diagnostic');
    expect(output).not.toMatch(/destroy|уничтож/i);
  }
});
