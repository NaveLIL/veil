/** Explicit web links only. Offsets refer to the original, unmodified message. */
export type WebLink = { start: number; end: number; url: string };

// RN 0.79's URL implementation does not implement protocol/hostname getters.
// This is lexical recognition, not a trust verdict or a network request.
export function isExplicitWebLink(value: string): boolean {
  if (!/^https?:\/\//i.test(value) || /[\s\u0000-\u001f\u007f\\<>"']/u.test(value)) return false;
  const authority = value.replace(/^https?:\/\//i, '').split(/[/?#]/, 1)[0];
  return !!authority && !authority.includes('@') && !/^[.:]+$/.test(authority);
}

export function messageWebLinks(text: string): WebLink[] {
  const links: WebLink[] = [];
  const pattern = /https?:\/\/[^\s<>"'\u0000-\u001f\u007f]+/giu;
  for (const match of text.matchAll(pattern)) {
    const start = match.index!;
    if (start && /[\p{L}\p{N}_:/]/u.test(text[start - 1])) continue;
    const candidate = match[0];
    const counts: Record<string, number> = {};
    for (const character of candidate) counts[character] = (counts[character] ?? 0) + 1;
    const pairs: Record<string, string> = { ')': '(', ']': '[', '}': '{' };
    let end = candidate.length;
    while (end > 0) {
      const character = candidate[end - 1], open = pairs[character];
      if (/[.,;:!?]/.test(character) || (open && (counts[character] ?? 0) > (counts[open] ?? 0))) {
        counts[character] -= 1; end -= 1; continue;
      }
      break;
    }
    const url = candidate.slice(0, end);
    if (isExplicitWebLink(url)) links.push({ start, end: start + url.length, url });
  }
  return links;
}
