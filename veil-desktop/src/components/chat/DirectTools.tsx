import { batch, createEffect, createMemo, createSignal, For, on, onCleanup, Show } from "solid-js";
import { Ban, Bell, BellOff, Bookmark, Check, Copy, Download, FileText, Image as Photo, Link2, Pin, PinOff, Search, ShieldCheck, SlidersHorizontal, X } from "lucide-solid";
import { invoke } from "@tauri-apps/api/core";
import { appStore, DIRECT_PIN, type Conversation, type Message, type MessageAttachment } from "@/stores/app";
import { validatedStoredMessages, storedMessageTimestamp } from "@/lib/identityIpcBoundary";
import { bindingArgs } from "@/lib/conversationDrafts";
import { directLinks, directExcerpt } from "@/lib/directLibrary";
import { toast } from "@/components/ui/toast";
import "./direct-tools.css";

const sections = [
  ["search", "Search", Search], ["pins", "Pins", Pin], ["saved", "Saved", Bookmark],
  ["photos", "Photos", Photo], ["files", "Files", FileText], ["links", "Links", Link2],
] as const;
const alerts = [["all", "All messages"], ["replies", "Replies to me"], ["muted", "Muted"]] as const;
type Tab = typeof sections[number][0];
type Mark = [string, boolean, boolean, boolean];
type PreferencesAction = Parameters<typeof appStore.setDirectPreference>[1];
type Options = {
  chat: () => Conversation | undefined;
  jump: (id: string) => Promise<void>;
  verify: (chat: Conversation, trigger: HTMLElement) => void;
  download: (msg: Message, ordinal: number, name: string) => Promise<void>;
};

export function createDirectTools(options: Options) {
  const scope = appStore.authenticatedServerScope;
  const chat = options.chat;
  const id = createMemo(() => chat()?.id);
  const blocked = () => !!chat()?.direct?.blocked;
  const [marks, setMarks] = createSignal(new Map<string, Mark>());
  const [panel, setPanel] = createSignal<Tab | "options" | null>(null);
  const [query, setQuery] = createSignal("");
  const [results, setResults] = createSignal<Message[]>([]);
  const [cursor, setCursor] = createSignal<string | null>(null);
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal(false);
  const [changing, setChanging] = createSignal(false);
  const [confirmBlock, setConfirm] = createSignal(false);
  const [pending, setPending] = createSignal<{id:string; add:boolean}>();
  const [revision, setRevision] = createSignal(0);
  const saved = (key: string) => !!marks().get(key)?.[1];
  const own = (key: string) => !!marks().get(key)?.[2];
  const pinned = (key: string) => own(key) || !!marks().get(key)?.[3];
  let lifetime = 0, request = 0, refreshId = 0;
  let timer: ReturnType<typeof setTimeout>, pinTimer: ReturnType<typeof setTimeout>;
  let root: HTMLDivElement | undefined, input: HTMLInputElement | undefined, settings: HTMLButtonElement | undefined;

  function show(next: ReturnType<typeof panel>) {
    batch(() => { setConfirm(false); setQuery(""); setPanel(next); });
    if (next && next !== "options") queueMicrotask(() => input?.focus());
  }
  function reset() {
    lifetime++; refreshId++; request++;
    clearTimeout(timer); clearTimeout(pinTimer);
    setPending(undefined); setChanging(false); setMarks(new Map()); show(null);
    setResults([]); setCursor(null);
  }
  async function refresh() {
    const conversationId = id(), current = scope(), ticket = ++refreshId;
    if (!conversationId || !current) return;
    try {
      const data = await invoke<Mark[]>("direct_marks", { conversationId, expectedBinding: bindingArgs(current) });
      if (ticket !== refreshId || scope() !== current || id() !== conversationId) return;
      if (!Array.isArray(data) || !data.every(m => Array.isArray(m) && m.length === 4 &&
        typeof m[0] === "string" && m.slice(1).every(v => typeof v === "boolean"))) throw Error();
      setMarks(new Map(data.map(m => [m[0], m])));
      const pin = pending();
      if (pin && own(pin.id) === pin.add) { clearTimeout(pinTimer); setPending(undefined); }
    } catch {
      if (ticket === refreshId) setMarks(new Map());
    }
  }
  async function preference(c: Conversation, action: PreferencesAction) {
    if (changing()) return;
    const token = lifetime;
    setChanging(true);
    try {
      await appStore.setDirectPreference(c, action);
      if (lifetime === token && (action === "block" || action === "unblock")) show(null);
    } catch {
      if (token === lifetime) toast.error("Couldn’t update Direct", "Reconnect and check the contact’s identity.");
    } finally { if (token === lifetime) setChanging(false); }
  }
  async function mark(m: Message, kind: "pin" | "save") {
    const current = scope(), token = lifetime, conversationId = id();
    if (!current || !conversationId || conversationId !== m.conversationId || m.failed || m.pending || m.deliveryUnknown) return;
    const target = { conversationId, messageId: m.id };
    try {
      if (kind === "pin") {
        if (pending() || blocked()) return;
        const add = !own(m.id);
        setPending({ id: m.id, add });
        pinTimer = setTimeout(async () => {
          await refresh();
          if (token === lifetime && pending()) {
            setPending(undefined); toast.warning("Pin change not confirmed", "Check again after reconnecting.");
          }
        }, 8000);
        await invoke("toggle_reaction", { ...target, userId: current.userId, add, emoji: DIRECT_PIN, ...bindingArgs(current) });
      } else {
        await invoke("save_direct_message", { ...target, save: !saved(m.id), expectedBinding: bindingArgs(current) });
        if (token === lifetime) setRevision(v => v+1);
      }
    } catch {
      if (token !== lifetime) return;
      if (kind === "pin") { clearTimeout(pinTimer); setPending(undefined); }
      toast.error(kind === "pin" ? "Couldn’t change this pin" : "Couldn’t update saved messages");
    }
  }

  async function load(before: string | null = null) {
    const conversationId = id(), current = scope(), ticket = ++request, tab = panel(), text = query();
    if (!current || !conversationId || !tab || tab === "options") return;
    const valid = () => ticket === request && scope() === current && conversationId === id();
    setBusy(true); setError(false);
    try {
      let next = before;
      const rows: Message[] = [];
      do {
        const data: { messages: unknown; next: string | null } = await invoke("direct_library", {
          conversationId, expectedBinding: bindingArgs(current), tab, query: text, before: next,
        });
        if (!valid()) return;
        if (data.next !== null && (!/^[1-9]\d{0,18}$/.test(data.next) || data.next === next)) throw Error();
        next = data.next;
        for (const m of validatedStoredMessages(data.messages, conversationId, current.canonicalServerOrigin)) {
          if (tab === "links" && !directLinks(m.text).length) continue;
          rows.push({ ...m, timestamp: storedMessageTimestamp(m), senderName: m.isOwn ? "You" : m.senderName || chat()?.name || "Contact" });
        }
      } while (!rows.length && next);
      setResults(previous => before ? [...previous, ...rows] : rows);
      setCursor(next);
    } catch { if (valid()) setError(true); }
    finally { if (valid()) setBusy(false); }
  }
  onCleanup(reset);
  createEffect(on([id, scope], () => {
    reset();
    if (id() && !chat()?.peerKey) void appStore.loadConversations();
    void refresh();
  }));
  createEffect(on([appStore.pinRevision, revision], () => void refresh(), { defer: true }));
  // Other chats and read receipts should never reset a scrolled library.
  const visibleContent = createMemo<Message[]>(() => {
    const key = id();
    if (!key || !panel() || panel() === "options") return [];
    return appStore.messages().filter(m => m.conversationId === key);
  }, [], {
    equals: (a,b) => a.length === b.length && a.every((m,i) => m.id === b[i].id && m.text === b[i].text
      && m.pending === b[i].pending && m.failed === b[i].failed && m.deliveryUnknown === b[i].deliveryUnknown),
  });
  createEffect(on([panel, query, revision, appStore.pinRevision, id, scope, visibleContent], () => {
    request++; clearTimeout(timer);
    setResults([]); setCursor(null); setError(false);
    if (!panel() || panel() === "options") return;
    setBusy(true);
    timer = setTimeout(() => void load(), query() ? 180 : 0);
  }));
  createEffect(() => {
    if (!id()) return;
    const outside = (e: Event) => { if (!root?.contains(e.target as Node)) show(null); };
    const keys = (e: KeyboardEvent) => {
      // Some Windows input methods deliver a virtual key with no scan code.
      const searchKey = e.code === "KeyF" || e.key.toLowerCase() === "f" || (!e.code && e.keyCode === 70);
      if ((e.ctrlKey || e.metaKey) && e.shiftKey && !e.altKey && searchKey
        && root?.isConnected && !document.querySelector('[role="dialog"][aria-modal="true"]')) {
        e.preventDefault(); e.stopPropagation(); show("search");
      } else if (panel() && e.key === "Escape") {
        e.stopPropagation(); e.preventDefault();
        root?.querySelector<HTMLButtonElement>(":scope > [aria-expanded=true]")?.focus(); show(null);
      }
    };
    document.addEventListener("pointerdown", outside);
    window.addEventListener("keydown", keys, true);
    onCleanup(() => { document.removeEventListener("pointerdown", outside); window.removeEventListener("keydown", keys, true); });
  });
  const togglePanel = (next: Tab | "options") => show(panel() === next ? null : next);
  const jump = (m: Message) => { show(null); void options.jump(m.id); };
  const copy = async (link: string) => {
    try { await invoke("copy_ephemeral", { text: link }); toast.info("Link copied"); }
    catch { toast.error("Couldn’t copy this link"); }
  };
  const Media = (props: { m: Message; file: MessageAttachment }) => {
    const [src, setSrc] = createSignal("");
    let target!: HTMLButtonElement;
    createEffect(() => {
      const current = scope(), conversationId = id(), file = props.file, messageId = props.m.id;
      if (!current || blocked() || !conversationId || file.plaintextSize > 8*1024*1024 || !target) return;
      let live = true;
      const observer = new IntersectionObserver(entries => {
        if (!entries.some(e => e.isIntersecting) || !live) return;
        observer.disconnect();
        void invoke<string>("direct_thumbnail", { conversationId, messageId, ordinal: file.ordinal, expectedBinding: bindingArgs(current) })
          .then(data => { if (live && data.startsWith("/9j/") && data.length < 512000) setSrc("data:image/jpeg;base64,"+data); })
          .catch(() => { /* The original attachment remains accessible in chat. */ });
      });
      observer.observe(target);
      onCleanup(() => { live = false; observer.disconnect(); setSrc(""); });
    });
    return <button ref={target} type="button" class="vd-photo" title={props.file.fileName} onClick={() => jump(props.m)}>
      <Show when={src()} fallback={<><Photo size={19}/><span>{props.file.fileName}</span></>}>
        <img alt={props.file.fileName} src={src()}/>
      </Show>
    </button>;
  };
  const Actions = (props: { message: Message }) => <Show when={id() === props.message.conversationId}>
    <button type="button" title={saved(props.message.id) ? "Remove from saved" : "Save on this device"}
      aria-pressed={saved(props.message.id)} onClick={() => void mark(props.message,"save")}>
      <Bookmark size={14} fill={saved(props.message.id) ? "currentColor" : "none"}/>
    </button>
    <button type="button" title={own(props.message.id) ? "Remove your pin" : "Pin for both of you"}
      aria-pressed={own(props.message.id)} disabled={!!pending()} onClick={() => void mark(props.message,"pin")}>
      <Show when={own(props.message.id)} fallback={<Pin size={14}/>}><PinOff size={14}/></Show>
    </button>
  </Show>;
  const Settings = () => <Show when={chat()}>{c => <>
    <button type="button" class="vra-choice" disabled={changing()} onClick={() => void preference(c(), c().direct?.pinned ? "unpin" : "pin")}>
      <Pin size={15}/>{c().direct?.pinned ? "Unpin conversation" : "Pin conversation"}
    </button>
    <button type="button" class="vra-choice" disabled={!c().peerKey || !c().peerUserId} onClick={() => {
      if (!settings) return;
      show(null); options.verify(c(),settings);
    }}><ShieldCheck size={16}/>Compare identity</button>
    <div class="vd-rule">Notifications on this device</div>
    <For each={alerts}>{([value,label]) => <button type="button" class="vra-choice"
      aria-pressed={(c().direct?.mode ?? "all") === value} disabled={blocked() || changing()}
      onClick={() => void preference(c(),value)}>
      <Show when={value === "muted"} fallback={<Bell size={14}/>}><BellOff size={14}/></Show>
      {label}<Show when={(c().direct?.mode ?? "all") === value}><Check size={14} style={{"margin-left":"auto"}}/></Show>
    </button>}</For>
    <div class="vd-rule">Privacy</div>
    <Show when={confirmBlock()} fallback={
      <button type="button" class="vra-choice vd-block" onClick={() => setConfirm(true)}><Ban size={15}/>{blocked() ? "Unblock Direct" : "Block Direct on this device"}</button>
    }>
      <div class="vd-confirm">
        <strong>{blocked() ? "Unblock " : "Block "}{c().name}?</strong>
        <small>{blocked()
          ? "New Direct messages and queued retries can resume. Discarded messages stay hidden."
          : "This device discards new Direct messages received while blocked and pauses outgoing retries. Previous messages stay. Other devices and shared groups are unaffected."}</small>
        <div><button type="button" onClick={() => setConfirm(false)}>Cancel</button>
          <button type="button" class="vd-block" disabled={changing()} onClick={() => void preference(c(), blocked() ? "unblock" : "block")}>{blocked() ? "Unblock" : "Block"}</button></div>
      </div>
    </Show>
  </>}</Show>;
  const Library = () => <>
    <label class="vd-search"><Search size={15}/><input ref={input} value={query()} maxLength={125}
      onInput={e => setQuery(e.currentTarget.value)}
      onKeyDown={e => {
        if (e.key === "Enter" && !e.isComposing && !busy() && results().length) {
          e.preventDefault(); jump(results()[0]);
        }
      }}
      aria-label="Search in this conversation" placeholder="Search messages and file names"/>
      <Show when={query()}><button type="button" title="Clear search" onClick={() => { setQuery(""); input?.focus(); }}><X size={13}/></button></Show>
    </label>
    <div class="vd-tabs"><For each={sections}>{([value, title, Icon]) =>
      <button type="button" aria-pressed={panel() === value} onClick={() => {setPanel(value); input?.focus();}}>
        <Icon size={15}/>{title}
      </button>
    }</For></div>
    <small>{panel() === "pins" ? "Shared pins · Each person controls their own pins" :
      panel() === "saved" ? "Private bookmarks on this device" : panel() === "links" ? "Copy links without opening them" : "From encrypted history on this device"}</small>
    <div class="vd-list" classList={{"vd-grid":panel() === "photos"}} aria-busy={busy()}>
      <For each={results()}>{m =>
        <Show when={panel() !== "photos"} fallback={
          <For each={m.attachments?.filter(f=>f.detectedMime.startsWith("image/"))}>{file => <Media m={m} file={file}/>}</For>
        }>
          <article class="vd-result">
            <button type="button" class="vd-hit" title="Go to message" onClick={() => jump(m)}>
              <span><b>{m.senderName}</b><time>{new Date(m.timestamp).toLocaleString([], { month:"short", day:"numeric", hour:"2-digit", minute:"2-digit" })}</time></span>
              <span dir="auto">{directExcerpt(m.text,query()) || m.attachments?.[0]?.fileName || "Attachment"}</span>
            </button>
            <Show when={panel() === "links"}>
              <For each={directLinks(m.text)}>{url => <button type="button" class="vd-file" title={url} onClick={() => void copy(url)}>
                <Link2 size={13}/><span dir="ltr">{url}</span><Copy size={13}/>
              </button>}</For>
            </Show>
            <Show when={panel() === "files"}>
              <For each={m.attachments}>{f => <button type="button" class="vd-file" title={"Save "+f.fileName}
                onClick={() => void options.download(m,f.ordinal,f.fileName)}>
                <FileText size={14}/><span>{f.fileName}</span><Download size={14}/>
              </button>}</For>
            </Show>
            <Show when={panel() === "saved" || panel() === "pins" && own(m.id) && !blocked()}>
              <button type="button" class="vd-remove" disabled={!!pending()} onClick={() => void mark(m,panel()==="saved"?"save":"pin")}>
                {panel() === "saved" ? "Remove from saved" : "Remove your pin"}
              </button>
            </Show>
          </article>
        </Show>
      }</For>
    </div>
    <Show when={busy()}><small role="status">Searching…</small></Show>
    <Show when={!busy() && !error() && !results().length}>
      <div class="vd-empty" role="status">{query() ? "No matches in this chat" : panel() === "saved" ? "Use the bookmark on a message to save it here." :
        panel() === "pins" ? "Pin a message to keep it here for both of you." : "Nothing here yet"}</div>
    </Show>
    <Show when={!busy() && (cursor() || error())}>
      <button type="button" class="vd-more" onClick={() => void load(cursor())}>{error() ? "Couldn’t load history · Retry" : "Show more"}</button>
    </Show>
  </>;
  const Controls = () => <Show when={id()}>
    <div ref={root} class="vra-tools vd-tools">
      <button type="button" title="Search conversation (Ctrl+Shift+F)" aria-keyshortcuts="Control+Shift+F" aria-label="Search conversation" aria-expanded={!!panel() && panel() !== "options"}
        onClick={() => show(panel() && panel()!=="options" ? null : "search")}><Search size={17}/></button>
      <button type="button" title="Pinned messages" aria-label="Pinned messages" aria-pressed={panel()==="pins"} onClick={() => togglePanel("pins")}><Pin size={16}/></button>
      <button type="button" title="Saved messages" aria-label="Saved messages" aria-pressed={panel()==="saved"} onClick={() => togglePanel("saved")}><Bookmark size={16}/></button>
      <button ref={settings} type="button" title="Direct settings" aria-label="Direct settings" aria-expanded={panel() === "options"}
        onClick={() => togglePanel("options")}>
        <Show when={!blocked()} fallback={<Ban size={16}/>}>
          <Show when={chat()?.direct?.mode !== "muted"} fallback={<BellOff size={16}/>}><SlidersHorizontal size={16}/></Show>
        </Show>
      </button>
      <Show when={panel()}>
        <section class="vra-panel vd-panel" classList={{"vd-library":panel()!=="options"}} aria-label="Direct">
          <header><strong>{panel() === "options" ? "Direct settings" : "Conversation library"}</strong>
            <button type="button" title="Close" onClick={() => show(null)}><X size={15}/></button>
          </header>
          <Show when={panel() === "options"} fallback={<Library/>}><Settings/></Show>
        </section>
      </Show>
    </div>
  </Show>;
  return { Controls, Actions, id, mark, own, pinned, saved, preference, pending, panel,
    openSettings: () => { show("options"); settings?.focus(); } };
}
