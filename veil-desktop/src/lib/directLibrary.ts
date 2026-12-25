import type { Conversation } from "@/stores/app";

export function orderedDirects(list: Conversation[], query: string) {
  const needle = query.trim().toLowerCase();
  return list.filter(c => !needle || c.name.toLowerCase().includes(needle))
    .sort((a,b) => Number(!!b.direct?.pinned) - Number(!!a.direct?.pinned));
}

// Never resolve a URL, render markup, or fetch a preview while browsing.
export function directLinks(text: string): string[] {
  const links = new Set<string>();
  for (const match of text.matchAll(/(?:^|[\s([<"'])(https?:\/\/[^\s<>"'`]+)/gi)) {
    const raw = match[1].replace(/[.,;:!?)\]}]+$/, "");
    if (raw.length > 4096 || /[\u0000-\u001f\u007f\\\u202a-\u202e\u2066-\u2069]/.test(raw)) continue;
    try {
      const url = new URL(raw);
      if (!url.username && !url.password && ["https:", "http:"].includes(url.protocol)) links.add(url.href);
    } catch { /* malformed text is never a link */ }
    if (links.size === 16) break;
  }
  return [...links];
}

export function directExcerpt(text: string, query: string) {
  const index = text.toLowerCase().indexOf(query.trim().toLowerCase());
  const start = Math.max(0, index - 32);
  return (start ? "…" : "") + text.slice(start, start + 155) + (start + 155 < text.length ? "…" : "");
}
