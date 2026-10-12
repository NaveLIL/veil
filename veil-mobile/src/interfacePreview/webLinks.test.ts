import { expect, test } from '@jest/globals';
import { isExplicitWebLink, messageWebLinks } from './webLinks';

test('extracts multiple explicit links without changing punctuation, multiline or balanced paths', () => {
  const text = 'Привет (https://example.org/a_(b)),\nשלום http://example.net/x?y=1#z!';
  expect(messageWebLinks(text).map(link => link.url)).toEqual(['https://example.org/a_(b)', 'http://example.net/x?y=1#z']);
  for (const link of messageWebLinks(text)) expect(text.slice(link.start, link.end)).toBe(link.url);
  expect(messageWebLinks('[https://example.org] https://example.net/path.')).toHaveLength(2);
});
test('never treats other schemes, embedded schemes, credentials or backslash ambiguity as web links', () => {
  for (const value of ['file:///a', 'intent://a', 'javascript:https://example.org', 'app://a', 'prefixhttps://example.org', 'https://', 'https://a\\b', 'https://user:password@example.org']) {
    expect(messageWebLinks(value)).toEqual([]);
  }
  for (const value of ['https://a\nb', 'https://a\u0000b', 'https://a b']) expect(isExplicitWebLink(value)).toBe(false);
});
test('keeps distinct occurrences and handles IPv6, Unicode and long URLs without truncating message content', () => {
  const long = `https://example.org/${'a'.repeat(8000)}`;
  const text = `${long} https://[::1]:443/a https://пример.рф/שלום ${long}`;
  expect(messageWebLinks(text).map(link => link.url)).toEqual([long, 'https://[::1]:443/a', 'https://пример.рф/שלום', long]);
});
