import type { ServerMember } from "@/stores/app";

const id = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const token = /<@([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})>/g;
const handle = /^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,63}$/;

export function mentionDirectory(space: string, members: readonly ServerMember[]) {
  const names = new Map<string, ServerMember | null>();
  const ids = new Map<string, ServerMember>();
  for (const m of members) {
    if (m.serverId !== space || !id.test(m.userId) || !handle.test(m.username)) continue;
    const name = m.username.toLowerCase();
    if (name === "everyone" || name === "here") continue;
    names.set(name, names.has(name) ? null : m);
    ids.set(m.userId, m);
  }
  function encode(text: string) {
    return text.replace(/(^|[\s([{])@([a-zA-Z0-9_-]{1,64})(?![\p{L}\p{N}_-])/gu, (word, before, name) => {
      const target = names.get(name.toLowerCase());
      return target ? before + "<@" + target.userId + ">" : word;
    });
  }
  function label(user: string) {
    return "@" + (ids.get(user)?.username ?? "member");
  }
  function display(text: string) {
    return text.replace(token, (_, user) => label(user));
  }
  function candidates(query: string, current?: string | null) {
    const found: ServerMember[] = [];
    let self: ServerMember | undefined;
    for (const [name, member] of names) {
      if (member && (name.includes(query) || member.nickname?.toLowerCase().includes(query))) {
        if (member.userId === current) self = member;
        else found.push(member);
      }
      if (found.length === 6) break;
    }
    if (self && found.length < 6) found.push(self);
    return found;
  }
  return { encode, display, label, candidates };
}

export function mentionQuery(text: string, caret: number) {
  if (caret < 1 || caret > text.length || /[\p{L}\p{N}_-]/u.test(text[caret] ?? "")) return;
  const match = /(?:^|[\s([{])@([\p{L}\p{N}_-]{0,64})$/u.exec(text.slice(0, caret));
  if (match) return { query: match[1].toLowerCase(), start: caret - match[1].length - 1, end: caret };
}

export function mentionParts(text: string) {
  return text.split(token);
}
