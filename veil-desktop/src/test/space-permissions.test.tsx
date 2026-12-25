import { fireEvent, render, screen, waitFor, within } from "@solidjs/testing-library";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { RoomAccessEditor } from "@/components/server/RoomAccessEditor";
import type { Role, RoomAccessRule, ServerMember } from "@/stores/app";
import { changeRule, roomPreview, validateRoomRules } from "@/security/roomAccess";
import { SpacePermission as P, spacePermissions, togglePermission, validMask } from "@/security/spacePermissions";

const api = vi.hoisted(() => ({ listRoomAccessRules: vi.fn(), upsertRoomAccessRule: vi.fn(), confirm: vi.fn() }));
vi.mock("@/stores/app", () => ({ appStore: api }));
vi.mock("@/lib/decisionDialog", () => ({ confirmDecision: api.confirm }));

const role = (name: string, position: number, permissions: number): Role => ({
  id: name, serverId: "space", name, position, permissions, isDefault: position === 0,
  hoist: false, mentionable: false,
});
const member = (userId: string, ...roleIds: string[]): ServerMember => ({
  userId, serverId: "space", roleIds, username: userId, joinedAt: "",
});
const roles = [
  role("everyone", 0, P.send | P.view),
  role("editor", 1, P.send),
  role("mod", 2, P.rooms | P.roles | P.remove),
  role("admin", 3, P.administrator),
];
const users = [member("owner"), member("bob", "mod"), member("cara"), member("ally", "mod")];
const restricted: RoomAccessRule = { targetId: "everyone", targetType: 0, deny: P.view, allow: P.history };
const staff: RoomAccessRule = { targetId: "mod", targetType: 0, deny: 0, allow: P.view };
const mute: RoomAccessRule = { targetId: "bob", targetType: 1, deny: P.send, allow: 0 };

describe("Space permissions", () => {
  it("keeps the administrator bit separate from the low bits", () => {
    expect(togglePermission(P.administrator + P.send, P.send)).toBe(P.administrator);
    expect(validMask(P.administrator + 1)).toBe(true);
    for (const mask of [2048, -1, 0.5, 2 ** 33, NaN]) expect(validMask(mask)).toBe(false);
    const admin = spacePermissions("space", "owner", "root", [member("root", "admin")], roles);
    expect(admin.has(P.ban)).toBe(true);
    expect(admin.above(users[0])).toBe(false);
  });

  it("requires both a lower rank and a subset of the caller's permissions", () => {
    const mod = spacePermissions("space", "owner", "bob", users, roles);
    expect(mod.assign(users[2], roles[1])).toBe(true);
    expect(mod.assign(users[2], roles[0])).toBe(false);
    expect(mod.assign(users[2], roles[2])).toBe(false);
    expect(mod.assign(users[2], role("extra", 1, P.ban))).toBe(false);
    for (const target of [users[0], users[1], users[3]]) expect(mod.above(target)).toBe(false);
    expect(mod.has(P.ban)).toBe(false);
    expect(spacePermissions("space", "owner", "owner", users, roles).assign(users[1], roles[3])).toBe(true);
  });

  it("rejects ambiguous directories and unknown grants", () => {
    for (const rows of [roles.slice(1), [...roles, roles[0]], [{ ...roles[0], serverId: "x" }, ...roles.slice(1)]]) {
      expect(spacePermissions("space", "owner", "bob", users, rows).settings).toBe(false);
    }
    expect(spacePermissions("space", "owner", "bob", [member("bob", "mod", "missing")], roles).settings).toBe(false);
    expect(spacePermissions("space", "owner", "bob", [...users, users[1]], roles).settings).toBe(false);
  });

  it("applies everyone, then combined roles, then the member exception", () => {
    const preview = roomPreview("space", "owner", roles, [restricted, staff, mute])!;
    expect(preview.forMember(users[0])! & P.view).toBeTruthy();
    expect(preview.forMember(users[1])! & (P.send | P.view)).toBe(P.view);
    expect(preview.forMember(users[2])! & P.view).toBe(0);
    expect(preview.forMember(member("x", "admin"))! & P.view).toBeTruthy();
    expect(preview.forMember(member("x", "gone"))).toBeNull();
    expect(changeRule(restricted, P.view, "inherit")).toEqual({ ...restricted, deny: 0 });
    for (const invalid of [[mute, mute], [{ ...mute, allow: P.send }], [{ ...mute, deny: P.roles }]]) {
      expect(() => validateRoomRules(invalid)).toThrow();
    }
  });
});

function openEditor() {
  return render(() => <RoomAccessEditor
    room={{ id: "r", serverId: "space", name: "private", channelType: 0, nsfw: false, position: 0, slowmodeSecs: 0 }}
    roles={roles} members={users} ownerId="owner" canEdit />);
}
const view = async () => within(await screen.findByRole("group", { name: /everyone.*View/ }));

describe("Room access editor", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    api.listRoomAccessRules.mockResolvedValue([restricted, staff, mute]);
  });

  it("confirms widening, changes only one target and refreshes the audience", async () => {
    api.confirm.mockResolvedValue(true);
    api.upsertRoomAccessRule.mockImplementation(async (_id, next) => {
      api.listRoomAccessRules.mockResolvedValue([next, staff, mute]);
    });
    openEditor();
    expect(await screen.findByText("3 of 4 members can see this Room")).toBeVisible();
    fireEvent.click((await view()).getByLabelText("Inherit"));
    expect(await screen.findByText("4 of 4 members can see this Room")).toBeVisible();
    expect(api.confirm).toHaveBeenCalledOnce();
    expect(api.upsertRoomAccessRule).toHaveBeenCalledExactlyOnceWith("r", { ...restricted, deny: 0 });
    fireEvent.click(screen.getByRole("button", { name: "Members" }));
    expect(screen.getByText("Read only")).toBeVisible();
  });

  it("does not overwrite a concurrent change", async () => {
    api.confirm.mockResolvedValue(true);
    api.listRoomAccessRules.mockResolvedValueOnce([restricted]).mockResolvedValue([]);
    openEditor();
    fireEvent.click((await view()).getByLabelText("Allow"));
    expect(await screen.findByText(/Access changed elsewhere/)).toBeVisible();
    expect(api.upsertRoomAccessRule).not.toHaveBeenCalled();
  });

  it("checks the saved rule instead of reporting a false success", async () => {
    api.confirm.mockResolvedValue(true);
    openEditor();
    fireEvent.click((await view()).getByLabelText("Allow"));
    expect(await screen.findByText(/Access changed elsewhere/)).toBeVisible();
    expect(api.upsertRoomAccessRule).toHaveBeenCalledOnce();
    expect(screen.queryByText("Access updated")).toBeNull();
  });

  it("drops a pending confirmation when leaving the Room", async () => {
    let resolve!: (accepted: boolean) => void;
    api.confirm.mockReturnValue(new Promise<boolean>(done => { resolve = done; }));
    const editor = openEditor();
    const controls = await view();
    fireEvent.click(controls.getByLabelText("Allow"));
    await waitFor(() => expect(controls.getByLabelText("Deny")).toBeDisabled());
    editor.unmount();
    resolve(true);
    await Promise.resolve();
    expect(api.listRoomAccessRules).toHaveBeenCalledOnce();
    expect(api.upsertRoomAccessRule).not.toHaveBeenCalled();
  });
});
