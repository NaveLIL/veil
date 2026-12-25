import type { Role, ServerMember } from "@/stores/app";

// The gateway authorizes every mutation. This projection controls affordances
// only. Administrator occupies bit 32, outside JS bitwise-number operations.
export const SpacePermission = {
  view: 1, send: 2, manageMessages: 4, mentionEveryone: 8, rooms: 16,
  roles: 32, remove: 64, ban: 128, invite: 256, space: 512, history: 1024,
  administrator: 2 ** 32,
} as const;
const P = SpacePermission;
const known = BigInt(P.administrator) | 2047n;
export const validMask = (value: number) =>
  Number.isSafeInteger(value) && value >= 0 && (BigInt(value) & ~known) === 0n;

export function togglePermission(mask: number, bit: number) {
  return Number(BigInt(mask) ^ BigInt(bit));
}

export function spacePermissions(spaceId: string | null | undefined, ownerId: string | undefined,
  userId: string | null | undefined, members: readonly ServerMember[], roles: readonly Role[]) {
  const owner = !!spaceId && !!userId && userId === ownerId;
  const everyone = roles.filter(r => r.isDefault);
  const byId = new Map(roles.map(r => [r.id, r]));
  const byUser = new Map(members.map(m => [m.userId, m]));
  const coherent = !!spaceId && !!ownerId && everyone.length === 1
    && byId.size === roles.length && byUser.size === members.length
    && roles.every(r => r.serverId === spaceId && validMask(r.permissions) && Number.isSafeInteger(r.position))
    && members.every(m => m.serverId === spaceId);
  function rank(id: string | null | undefined) {
    const member = id && byUser.get(id);
    if (!coherent || !member) return;
    let mask = BigInt(everyone[0].permissions);
    let highest = everyone[0].position;
    for (const roleId of member.roleIds) {
      const role = byId.get(roleId);
      if (!role) return;
      mask |= BigInt(role.permissions);
      highest = Math.max(highest, role.position);
    }
    return { mask, highest };
  }
  const me = rank(userId);
  const admin = owner || !!(me && (me.mask & BigInt(P.administrator)));
  const has = (bits: number) => validMask(bits) && (admin ||
    (!!me && (me.mask & BigInt(bits)) === BigInt(bits)));
  function above(target: ServerMember) {
    if (target.serverId !== spaceId || target.userId === userId || target.userId === ownerId) return false;
    const other = rank(target.userId);
    return owner || (!!me && !!other && me.highest > other.highest);
  }
  const manageRole = (r: Role) => r.serverId === spaceId && validMask(r.permissions)
    && has(P.roles) && (owner || (!!me && r.position < me.highest && has(r.permissions)));
  return {
    owner, admin, has, above, manageRole,
    canPin(id: string | null | undefined) {
      if (!id || !spaceId || !ownerId) return false;
      if (id === ownerId) return true;
      const actor = rank(id);
      const required = BigInt(P.view | P.send | P.history | P.manageMessages);
      return !!actor && ((actor.mask & BigInt(P.administrator)) !== 0n ||
        (actor.mask & required) === required);
    },
    createRole: has(P.roles) && (owner || (me?.highest ?? 0) > 0),
    assign: (member: ServerMember, r: Role) => above(member) && !r.isDefault && manageRole(r),
    settings: [P.space, P.rooms, P.roles, P.remove, P.ban, P.invite].some(has),
  };
}
