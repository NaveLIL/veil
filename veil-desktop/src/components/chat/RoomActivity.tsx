import { createEffect, createMemo, createSignal, For, on, onCleanup, Show } from "solid-js";
import { AtSign, Bell, BellOff, Check, Pin, PinOff, Reply, X } from "lucide-solid";
import { invoke } from "@tauri-apps/api/core";
import { appStore, ROOM_PIN, CIRCLE_PIN, type GroupMember, type Message, type ServerMember } from "@/stores/app";
import { validatedStoredMessages } from "@/lib/identityIpcBoundary";
import { bindingArgs } from "@/lib/conversationDrafts";
import { mentionDirectory, mentionQuery } from "@/lib/roomMentions";
import { toast } from "@/components/ui/toast";
import "./room-activity.css";

type Mode = "all" | "mentions" | "muted";
const choices = [
  { id: "all", title: "All messages", icon: Bell },
  { id: "mentions", title: "Mentions and replies", icon: AtSign },
  { id: "muted", title: "Mute notifications", icon: BellOff },
] as const;
type PinRecord = { actors: string[]; message: Message };
interface Options {
  room: () => string | null;
  circle?: () => GroupMember[] | undefined;
  allowed: (id: string) => boolean;
  input: () => HTMLTextAreaElement | undefined;
  jump: (id: string) => void;
  reply: (message: Message) => void;
  max: number;
}

export function createRoomTools(options: Options) {
  const room = createMemo(options.room);
  const scope = appStore.authenticatedServerScope;
  const area = () => options.circle?.() ? "Circle" : "Room";
  const people = createMemo(() => {
    const members = options.circle?.(), id = room();
    if (id && members) return mentionDirectory(id, members.map(m => ({...m,serverId:id,roleIds:[]})));
    const space = appStore.activeServerId();
    return space && room() ? mentionDirectory(space, appStore.serverMembers()[space] ?? []) : null;
  });
  const display = (text: string) => people()?.display(text) ?? text;
  const encode = (text: string) => people()?.encode(text) ?? text;
  const [panel, setPanel] = createSignal<"pins" | "alerts" | null>(null);
  const [mode, setMode] = createSignal<Mode>();
  const [records, setRecords] = createSignal<PinRecord[]>([]);
  const [failure, setFailure] = createSignal(false);
  const [saving, setSaving] = createSignal(false);
  const [mutation, setMutation] = createSignal<{ id: string; add: boolean }>();
  const pins = createMemo(() => records().filter(item => item.actors.some(options.allowed)));
  const pinned = createMemo(() => new Map(pins().map(item => [item.message.id, item])));
  const own = (id: string) => !!pinned().get(id)?.actors.includes(appStore.userId() ?? "");
  const manage = () => !!room() && !!mode() && options.allowed(appStore.userId() ?? "");
  let serial = 0, lifetime = 0;
  let timeout: ReturnType<typeof setTimeout> | undefined;
  let popup: HTMLDivElement | undefined;
  function retire() {
    serial++; lifetime++;
    clearTimeout(timeout);
    setPanel(null); setMode(undefined); setRecords([]); setFailure(false);
    setMutation(undefined); setSaving(false); setQuery(undefined);
  }
  onCleanup(retire);
  async function refresh() {
    const id = room(), current = scope(), ticket = ++serial;
    if (!id || !current) return;
    try {
      const data = await invoke<{ mode: Mode; pins: { actors: string[]; message: unknown }[] }>("room_activity", {
        conversationId: id, expectedBinding: bindingArgs(current),
      });
      if (serial !== ticket || scope() !== current || room() !== id) return;
      if (!choices.some(c => c.id === data.mode) || !Array.isArray(data.pins) || data.pins.length > 100) throw Error();
      const rows = data.pins.map(p => {
        if (!Array.isArray(p.actors) || p.actors.some(actor => typeof actor !== "string")) throw Error();
        const [message] = validatedStoredMessages([p.message], id, current.canonicalServerOrigin);
        return { actors: p.actors, message: { ...message, senderName: message.isOwn ? "You" : message.senderName || "Member" } };
      });
      setMode(data.mode); setRecords(rows); setFailure(false);
      const pending = mutation();
      if (pending && own(pending.id) === pending.add) {
        clearTimeout(timeout); setMutation(undefined);
      }
    } catch {
      if (serial === ticket) { setFailure(true); setMode(undefined); setRecords([]); }
    }
  }
  async function choose(next: Mode) {
    const id = room(), current = scope(), token = lifetime;
    if (!current || !id || saving() || !mode()) return;
    setSaving(true);
    try {
      await invoke("set_room_alert_mode", { conversationId: id, mode: next, expectedBinding: bindingArgs(current) });
      if (lifetime === token) await refresh();
    } catch {
      if (lifetime === token) toast.error("Couldn’t save notifications");
    } finally { if (lifetime === token) setSaving(false); }
  }
  async function toggle(message: Message) {
    const id = room(), current = scope(), token = lifetime;
    if (!id || message.conversationId !== id || !current || !manage() || mutation()
      || message.failed || message.pending || message.deliveryUnknown) return;
    const add = !own(message.id);
    setMutation({id: message.id, add});
    timeout = setTimeout(async () => {
      await refresh();
      if (token === lifetime && mutation()) {
        setMutation(undefined);
        toast.warning("Pin change not confirmed", "Check the chat after reconnecting.");
      }
    }, 8000);
    try {
      await invoke("toggle_reaction", {
        messageId: message.id, conversationId: id, emoji: options.circle?.() ? CIRCLE_PIN : ROOM_PIN, add,
        userId: current.userId, ...bindingArgs(current),
      });
    } catch {
      if (token === lifetime) {
        clearTimeout(timeout); setMutation(undefined); toast.error("Couldn’t change this pin");
      }
    }
  }

  const [query, setQuery] = createSignal<ReturnType<typeof mentionQuery>>();
  const [index, setIndex] = createSignal(0);
  const suggestions = createMemo(() => query() ? people()?.candidates(query()!.query, appStore.userId()) ?? [] : []);
  const inspect = (el: HTMLTextAreaElement) => {
    setIndex(0);
    setQuery(room() && el.selectionStart === el.selectionEnd ? mentionQuery(el.value, el.selectionStart) : undefined);
  };
  function complete(person: ServerMember) {
    const current = query(), el = options.input();
    if (!el || !current || !suggestions().includes(person) || el.selectionStart !== current.end ||
      el.selectionEnd !== current.end || mentionQuery(el.value,el.selectionStart)?.start !== current.start) return;
    const name = "@" + person.username + (/\s/.test(el.value[current.end] ?? "") ? "" : " ");
    if (el.value.length + name.length - current.end + current.start > options.max) return;
    el.setRangeText(name, current.start, current.end, "end");
    if (el.value[el.selectionEnd] === " ") el.setSelectionRange(el.selectionEnd+1, el.selectionEnd+1);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    setQuery(undefined); el.focus();
  }
  function key(e: KeyboardEvent) {
    const items = suggestions();
    if (!items.length || e.isComposing || e.altKey || e.metaKey || e.ctrlKey || e.shiftKey) return false;
    if (!["ArrowDown","ArrowUp","Enter","Tab","Escape"].includes(e.key)) return false;
    e.preventDefault(); e.stopPropagation();
    if (e.key === "Escape") setQuery(undefined);
    else if (e.key === "Enter" || e.key === "Tab") complete(items[index()] ?? items[0]);
    else setIndex(i => (i + items.length + (e.key === "ArrowDown" ? 1 : -1)) % items.length);
    return true;
  }
  createEffect(on([room, scope], () => { retire(); void refresh(); }));
  createEffect(on(appStore.pinRevision, () => void refresh(), {defer:true}));
  createEffect(() => {
    if (!panel()) return;
    const outside = (e: Event) => { if (!popup?.contains(e.target as Node)) setPanel(null); };
    const escape = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation(); popup?.querySelector<HTMLButtonElement>("[aria-expanded=true]")?.focus();
        setPanel(null);
      }
    };
    document.addEventListener("pointerdown", outside, true);
    document.addEventListener("keydown", escape, true);
    onCleanup(() => {
      document.removeEventListener("pointerdown", outside, true);
      document.removeEventListener("keydown", escape, true);
    });
  });
  function open(next: "pins" | "alerts") {
    setPanel(prev => prev === next ? null : next);
    if (panel()) void refresh();
  }
  const Controls = () => <Show when={room()}>
    <div class="vra-tools" ref={popup}>
      <button type="button" aria-label="Pinned messages" title="Pinned messages"
        aria-expanded={panel() === "pins"} onClick={() => open("pins")}>
        <Pin size={16}/><Show when={pins().length}><span>{pins().length}</span></Show>
      </button>
      <button type="button" aria-label={area() + " notifications"} title={choices.find(c => c.id === mode())?.title ?? area() + " notifications"}
        aria-expanded={panel() === "alerts"} onClick={() => open("alerts")}>
        <Show when={mode() !== "muted"} fallback={<BellOff size={16}/>}>
          <Show when={mode() !== "mentions"} fallback={<AtSign size={16}/>}><Bell size={16}/></Show>
        </Show>
      </button>
      <Show when={panel()}>
        <section class="vra-panel" aria-label={panel() === "pins" ? "Pinned messages" : area() + " notifications"}>
          <header><strong>{panel() === "pins" ? "Pinned messages" : area() + " notifications"}</strong>
            <button type="button" aria-label="Close panel" onClick={() => setPanel(null)}><X size={16}/></button>
          </header>
          <Show when={mode()} fallback={<button type="button" onClick={() => void refresh()} disabled={!failure()}>
            {failure() ? "Couldn’t load settings. Retry" : "Loading…"}
          </button>}>
            <Show when={panel() === "pins"} fallback={<>
              <For each={choices}>{entry =>
                <button type="button" class="vra-choice" aria-pressed={mode() === entry.id}
                  disabled={saving()} onClick={() => void choose(entry.id)}>
                  <entry.icon size={16}/>{entry.id === "muted" ? "Mute this " + area() : entry.title}
                  <Show when={mode() === entry.id}><Check size={15}/></Show>
                </button>}
              </For>
              <small>On this device. Muting keeps unread counts. Windows previews hide names and message text.</small>
            </>}>
              <For each={pins()} fallback={<small>{options.circle?.() ? "No pins yet. Pin a message from the chat." : "No pins yet. Room moderators can pin a message from the chat."}</small>}>
                {pin => <div class="vra-pin">
                  <button type="button" onClick={() => { setPanel(null); options.jump(pin.message.id); }}>
                    <strong>{pin.message.senderName}</strong>
                    <time>{new Date(pin.message.timestamp).toLocaleDateString()}</time>
                    <bdi>{display(pin.message.text) || "Attachment"}</bdi>
                  </button>
                  <Show when={own(pin.message.id) && manage()}>
                    <button type="button" disabled={!!mutation()} title="Remove your pin" aria-label="Remove your pin"
                      onClick={() => void toggle(pin.message)}><PinOff size={15}/></button>
                  </Show>
                </div>}
              </For>
              <Show when={manage() && pins().length}><small>Shared with this {area()}. You can remove your own pins.</small></Show>
            </Show>
          </Show>
        </section>
      </Show>
    </div>
  </Show>;
  const Suggestions = () => <Show when={suggestions().length}>
    <div class="vra-suggest" role="listbox" id="room-mentions" aria-label="Mention a member">
      <For each={suggestions()}>{(m,i) =>
        <button type="button" id={"mention-"+i()} role="option" aria-selected={index() === i()}
          onMouseDown={e => e.preventDefault()} onClick={() => complete(m)}>
          <AtSign size={15}/><bdi>{m.username}</bdi>
          <Show when={m.nickname}><bdi>{m.nickname}</bdi></Show>
        </button>}
      </For>
    </div>
  </Show>;
  const Actions = (props: { message: Message; children?: import("solid-js").JSX.Element }) => <div class="vra-actions">
    {props.children}
    <button type="button" aria-label="Reply" title="Reply" onClick={() => options.reply(props.message)}><Reply size={15}/></button>
    <Show when={manage()}>
      <button type="button" aria-label={own(props.message.id) ? "Remove your pin" : "Pin message"}
        title={own(props.message.id) ? "Remove your pin" : "Pin message"} disabled={!!mutation()}
        onClick={() => void toggle(props.message)}>
        <Show when={own(props.message.id)} fallback={<Pin size={14}/>}><PinOff size={14}/></Show>
      </button>
    </Show>
  </div>;
  return { panel, Controls, Suggestions, Actions, people, encode, display, inspect, key, manage, own, toggle,
    dismiss: () => setQuery(undefined), selected: () => suggestions().length ? "mention-"+index() : undefined,
    pinned: (id:string) => pinned().has(id) };
}
