import { createMemo, createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { LockKeyhole, Users, Check, Minus, X } from "lucide-solid";
import { appStore, type Channel, type Role, type RoomAccessRule, type ServerMember } from "@/stores/app";
import { confirmDecision } from "@/lib/decisionDialog";
import { SpacePermission as P } from "@/security/spacePermissions";
import { changeRule, roomPreview, validateRoomRules, type Choice } from "@/security/roomAccess";
import "./room-access.css";

interface Props {
  room: Channel;
  roles: Role[];
  members: ServerMember[];
  ownerId?: string;
  canEdit: boolean;
}

const modes = [
  { value: "inherit", label: "Inherit", icon: Minus },
  { value: "allow", label: "Allow", icon: Check },
  { value: "deny", label: "Deny", icon: X },
] as const;
const actions = [{ bit: P.view, label: "View" }, { bit: P.send, label: "Send" }];

export function RoomAccessEditor(props: Props) {
  const [rules, setRules] = createSignal<readonly RoomAccessRule[]>();
  const [busy, setBusy] = createSignal(false);
  const [notice, setNotice] = createSignal("");
  const [filter, setFilter] = createSignal("");
  const [people, setPeople] = createSignal(false);
  const [page, setPage] = createSignal(1);
  const roomId = props.room.id;
  let alive = true;
  onCleanup(() => { alive = false; });
  const current = () => alive && props.room.id === roomId && props.canEdit;
  const preview = createMemo(() => rules()
    && roomPreview(props.room.serverId, props.ownerId, props.roles, rules()!));
  const audience = createMemo(() => {
    const p = preview();
    if (!p || !props.members.length) return "Checking access";
    let count = 0;
    for (const m of props.members) {
      const bits = p.forMember(m);
      if (bits === null) return "Checking access";
      if (bits & P.view) count++;
    }
    return `${count} of ${props.members.length} members can see this Room`;
  });
  const read = async () => {
    const next = validateRoomRules(await appStore.listRoomAccessRules(roomId));
    if (current()) setRules(next);
    return next;
  };
  const retry = async () => {
    if (busy() || !current()) return;
    setBusy(true);
    setNotice("");
    try { await read(); }
    catch { if (alive) setNotice("Couldn’t verify access. Reload before making changes."); }
    finally { if (alive) setBusy(false); }
  };
  onMount(() => void retry());

  const change = async (rule: RoomAccessRule, bit: number, mode: Choice, name: string) => {
    if (!current() || busy() || !preview()) return;
    const next = changeRule(rule, bit, mode);
    if (next.allow === rule.allow && next.deny === rule.deny) return;
    setBusy(true);
    setNotice("");
    try {
      const widening = mode === "allow" || !!(rule.deny & bit);
      if (widening && !await confirmDecision({
        title: "Change Room access?",
        message: `${name} may gain permission to ${bit === P.view ? "view" : "send messages in"} #${props.room.name}. Other exceptions will stay in place.`,
        confirmLabel: "Apply change",
      })) return;
      if (!current()) return;
      // Detect concurrent changes before replacing this target's masks.
      const latest = validateRoomRules(await appStore.listRoomAccessRules(roomId));
      if (!current()) return;
      const before = latest.find(r => r.targetId === rule.targetId && r.targetType === rule.targetType);
      if ((before?.allow ?? 0) !== rule.allow || (before?.deny ?? 0) !== rule.deny) {
        setRules(latest);
        setNotice("Access changed elsewhere. Review the updated permissions.");
        return;
      }
      await appStore.upsertRoomAccessRule(roomId, next);
      if (!current()) return;
      const saved = (await read()).find(r => r.targetId === next.targetId && r.targetType === next.targetType);
      if (current()) setNotice((saved?.allow ?? 0) === next.allow && (saved?.deny ?? 0) === next.deny
        ? "Access updated" : "Access changed elsewhere. Review the updated permissions.");
    } catch {
      if (!alive) return;
      setRules(undefined);
      setNotice("Couldn’t confirm this change. Reload to check the current rules.");
    } finally { if (alive) setBusy(false); }
  };
  const targets = createMemo(() => {
    const p = preview();
    if (!p) return [];
    const rows = people()
      ? props.members.filter(m => m.userId !== props.ownerId).map(m => {
        const bits = p.forMember(m);
        const detail = bits === null ? "Checking" : !(bits & P.view) ? "Hidden"
          : bits & P.send ? "Can send" : "Read only";
        return { name: m.nickname || m.username, detail, rule: p.rule(m.userId, 1) };
      })
      : [p.base, ...props.roles.filter(r => !r.isDefault)].map(r => ({
        name: r.name, detail: r.isDefault ? "Default" : `Rank ${r.position}`, rule: p.rule(r.id, 0),
      }));
    return rows.filter(r => r.name.toLowerCase().includes(filter().trim().toLowerCase()));
  });
  return <section class="veil-access" aria-label="Room permissions" aria-busy={busy()}>
    <Show when={preview()} fallback={
      <div class="va-status" role="status">{notice() || (busy() ? "Loading access…" : "Waiting for the Space roles")}
        <button type="button" disabled={busy()} onClick={() => void retry()}>Reload</button></div>
    }>{p => <>
      <header>
        <Show when={p().defaultRule.deny & P.view} fallback={<Users size={17} />}><LockKeyhole size={17} /></Show>
        <div><strong>{p().defaultRule.deny & P.view ? "Restricted by default" : "Room access"}</strong>
          <small>{audience()}</small></div>
      </header>
      <small role="status">{busy() ? "Checking permissions…" : notice() || "Access changes apply immediately."}</small>
      <div class="va-tools">
        <div class="va-switch">
          <For each={["Roles", "Members"]}>{(label, i) =>
            <button type="button" aria-pressed={people() === !!i()} onClick={() => {
              setPeople(!!i()); setFilter(""); setPage(1);
            }}>{label}</button>}</For>
        </div>
        <input type="search" aria-label="Filter access list" placeholder={people() ? "Find a member…" : "Find a role…"} value={filter()}
          onInput={e => { setFilter(e.currentTarget.value); setPage(1); }} />
      </div>
      <div class="va-row va-label"><span>Applies to</span><span>View</span><span>Send</span></div>
      <div class="va-list">
        <For each={targets().slice(0, 30 * page())} fallback={<small>No matches</small>}>{t =>
          <div class="va-row">
            <div><bdi title={t.name}>{t.name}</bdi><small>{t.detail}</small></div>
            <For each={actions}>{act =>
              <div class="va-switch" role="group" aria-label={`${t.name} · ${act.label}`}>
                <For each={modes}>{m => {
                  const checked = () => m.value === "inherit" ? !((t.rule.allow | t.rule.deny) & act.bit)
                    : !!(t.rule[m.value] & act.bit);
                  return <button type="button" aria-label={m.label} title={m.label}
                    aria-pressed={checked()} data-mode={m.value} disabled={busy()}
                    onClick={() => void change(t.rule, act.bit, m.value, t.name)}><m.icon size={14} /></button>;
                }}</For>
              </div>
            }</For>
          </div>
        }</For>
        <Show when={targets().length > 30 * page()}>
          <button type="button" onClick={() => setPage(n => n + 1)}>Show more</button>
        </Show>
      </div>
      <small>− Inherit　✓ Allow　× Deny</small>
      <small>Member rules take priority over roles. Owners and administrators always have access.</small>
    </>}</Show>
  </section>;
}
