import type { Role, RoomAccessRule, ServerMember } from "@/stores/app";
import { SpacePermission as P, validMask } from "./spacePermissions";

export type Choice = "inherit" | "allow" | "deny";
const roomBits = P.view | P.send | P.manageMessages | P.mentionEveryone | P.rooms | P.history;

export function validateRoomRules(rules: readonly RoomAccessRule[]) {
  const seen = new Set<string>();
  for (const r of rules) {
    const key = r.targetType + "/" + r.targetId;
    if (seen.has(key) || !r.targetId || (r.targetType !== 0 && r.targetType !== 1)
      || !Number.isSafeInteger(r.allow) || !Number.isSafeInteger(r.deny)
      || r.allow < 0 || r.deny < 0 || r.allow > roomBits || r.deny > roomBits
      || ((r.allow | r.deny) & ~roomBits) || (r.allow & r.deny)) throw Error("Invalid Room permissions");
    seen.add(key);
  }
  return rules;
}

// Change exactly one bit. Going back to inheritance never clears other
// members' exceptions or permission bits outside this editor.
export function changeRule(rule: RoomAccessRule, bit: number, choice: Choice): RoomAccessRule {
  return { ...rule,
    allow: (rule.allow & ~bit) | (choice === "allow" ? bit : 0),
    deny: (rule.deny & ~bit) | (choice === "deny" ? bit : 0),
  };
}

export function roomPreview(spaceId: string, ownerId: string | undefined, roles: readonly Role[],
  rules: readonly RoomAccessRule[]) {
  const defaults = roles.filter(r => r.isDefault);
  const byId = new Map(roles.map(r => [r.id, r]));
  if (!ownerId || defaults.length !== 1 || roles.length !== byId.size
    || roles.some(r => r.serverId !== spaceId || !validMask(r.permissions))) return null;
  const base = defaults[0];
  const index = new Map(rules.map(r => [r.targetType + "/" + r.targetId, r]));
  const rule = (id: string, kind: 0 | 1) => index.get(kind + "/" + id)
    ?? { targetId: id, targetType: kind, allow: 0, deny: 0 };
  const apply = (n: number, r: Pick<RoomAccessRule, "allow" | "deny">) => (n & ~r.deny) | r.allow;
  const defaultRule = rule(base.id, 0);
  function forMember(m: ServerMember) {
    if (m.serverId !== spaceId) return null;
    if (m.userId === ownerId) return roomBits;
    let bits = base.permissions;
    let allow = 0, deny = 0;
    for (const id of m.roleIds) {
      const role = byId.get(id);
      if (!role) return null;
      if (role.isDefault) continue;
      if (role.permissions >= P.administrator) return roomBits;
      bits |= role.permissions;
      const override = rule(id, 0);
      allow |= override.allow;
      deny |= override.deny;
    }
    if (base.permissions >= P.administrator) return roomBits;
    return apply(apply(apply(bits, defaultRule), { allow, deny }), rule(m.userId, 1));
  }
  return { base, defaultRule, rule, forMember };
}
