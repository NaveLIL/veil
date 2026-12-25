import { createEffect, createMemo, createSignal, For, on, onCleanup, Show } from "solid-js";
import { Channel, invoke } from "@tauri-apps/api/core";
import { AudioLines, Check, ChevronLeft, ChevronRight, Download, FileText, Forward, Image, LoaderCircle,
  Lock, Maximize2, Mic, Minimize2, Play, RotateCw, Search, Send, Square, Trash2, Users, Video } from "lucide-solid";
import { IslandDialog } from "@/components/ui/IslandDialog";
import { toast } from "@/components/ui/toast";
import { bindingArgs } from "@/lib/conversationDrafts";
import { duration, VoiceClip } from "@/lib/voice";
import { appStore, type AttachmentProgress, type Message, type MessageAttachment } from "@/stores/app";
import type { createTransferQueue } from "./TransferQueue";
import "./media.css";

type Item = { message: Message; file: MessageAttachment };
type Options = {
  chat: () => string | null;
  messages: () => Message[];
  transfers: ReturnType<typeof createTransferQueue>;
  save: (m: Message, ordinal: number, name: string) => void;
  saving: () => string | null;
  size: (bytes: number) => string;
  reply: () => Message | null;
  clearReply: () => void;
  busy: () => boolean;
};
const photo = (f: MessageAttachment) => /^(image\/(png|jpeg|webp))$/.test(f.detectedMime) && f.plaintextSize <= 8 * 1024 ** 2;
const video = (f: MessageAttachment) => /^video\/(mp4|webm|quicktime|x-matroska)$/.test(f.detectedMime);
const audio = (f: MessageAttachment) => /^audio\/(mp4|x-m4a|mpeg|wav|x-wav|ogg|flac|x-flac|webm|aac)$/.test(f.detectedMime);
const playable = (f: MessageAttachment) => photo(f) || video(f) || audio(f);
const voice = (f: MessageAttachment) => f.fileName === "Voice message.wav" && /^audio\/(x-)?wav$/.test(f.detectedMime);
const stable = (m: Message) => !m.pending && !m.failed && !m.deliveryUnknown && !m.queuedDirect;
const key = (item: Item) => item.message.id + ":" + item.file.ordinal + ":" + item.file.mediaId;
const revoke = (url: string) => void invoke("close_media_source", { url }).catch(() => {});
function describe(f: MessageAttachment) {
  return voice(f) ? "Voice message" : f.fileName;
}

export function createMediaTools(options: Options) {
  const [selected, select] = createSignal("");
  const [original, forward] = createSignal<Message>();
  const [query, search] = createSignal("");
  const [target, choose] = createSignal("");
  const [sending, setSending] = createSignal(false);
  const [stage, setStage] = createSignal<"asking" | "live" | "review">();
  const [seconds, time] = createSignal(0);
  const [playing, play] = createSignal(false);
  const [peaks, setPeaks] = createSignal<number[]>([]);
  let clip: VoiceClip | undefined;
  let generation = 0;
  const scope = appStore.authenticatedServerScope;
  const chat = createMemo(options.chat);
  const gallery = createMemo(() => selected() && chat() ? options.messages().filter(stable).flatMap(message =>
    (message.attachments ?? []).filter(playable).map(file => ({ message, file }))) : []);
  const index = () => gallery().findIndex(item => key(item) === selected());
  const open = () => !!selected() || !!original();
  const change = (offset: number) => {
    const next = gallery()[index() + offset];
    if (next) select(key(next));
  };
  const discard = () => {
    clip?.discard();
    clip = undefined;
    setStage(undefined);
    play(false);
    time(0);
    setPeaks([]);
  };
  const close = () => { select(""); forward(undefined); choose(""); search(""); };
  const reset = () => { ++generation; discard(); close(); setSending(false); };
  createEffect(on([chat, scope], reset));
  onCleanup(reset);
  createEffect(() => {
    if (selected() && index() < 0) select("");
    const current = original();
    if (current && !options.messages().some(m => m.id === current.id && stable(m) && m.text === current.text
      && JSON.stringify(m.attachments) === JSON.stringify(current.attachments))) close();
  });
  const keyboard = (e: KeyboardEvent) => {
    if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
    if (selected() && !(e.target instanceof HTMLMediaElement)) {
      if (e.key === "ArrowLeft") change(-1);
      if (e.key === "ArrowRight") change(1);
    } else if (e.key === "Escape" && stage() && !open() && !sending()) discard();
  };
  const hidden = () => { if (document.hidden) { clip?.stop(); clip?.pause(); play(false); } };
  window.addEventListener("keydown", keyboard);
  document.addEventListener("visibilitychange", hidden);
  onCleanup(() => {
    window.removeEventListener("keydown", keyboard);
    document.removeEventListener("visibilitychange", hidden);
  });

  const capture = async () => {
    if (clip || !chat() || sending() || options.busy()) return;
    const session = clip = new VoiceClip();
    setStage("asking");
    const failed = () => {
      if (session !== clip) return;
      discard();
      toast.error("Microphone unavailable", "Check microphone permissions and try again.");
    };
    try {
      await session.start((t, level, done) => {
        if (session !== clip) return;
        if (done && t < .2) {
          discard();
          toast.info("Recording too short", "Record at least 0.2 seconds.");
          return;
        }
        time(t);
        setPeaks(previous => [...previous.slice(-51), level]);
        setStage(done ? "review" : "live");
      }, failed);
      if (session === clip && document.hidden) session.stop();
    } catch { failed(); }
  };
  const listen = () => {
    if (playing()) { clip?.pause(); play(false); return; }
    const session = clip;
    play(true);
    const stop = () => { if (clip === session) play(false); };
    void session?.play(stop).catch(stop);
  };
  const recipients = createMemo(() => !original() ? [] : appStore.conversations().filter(c =>
    c.id !== chat() && c.type !== "channel" && !c.direct?.blocked &&
    !appStore.conversationCryptoDiagnostics()[c.id] && (!c.serverOrigin || c.serverOrigin === scope()?.canonicalServerOrigin)));
  const destination = () => recipients().find(c => c.id === target());
  const large = () => (original()?.attachments ?? []).reduce((sum, f) => sum + f.plaintextSize, 0) > 32 * 1024 ** 2;
  const send = async (message?: Message) => {
    const current = scope(), sourceId = chat(), ticket = generation, reply = options.reply();
    const to = message ? destination() : appStore.activeConversation();
    if (!current || !sourceId || !to || sending() || options.busy() ||
      (message ? large() || original() !== message : !clip || stage() !== "review" || to.id !== sourceId)) return;
    const valid = () => ticket === generation && current === scope() && sourceId === chat();
    setSending(true);
    clip?.pause();
    play(false);
    const progress = new Channel<AttachmentProgress>();
    let queued = false;
    progress.onmessage = update => {
      if (update.entry) queued = true;
      if (current === scope()) options.transfers.update(progress, update);
    };
    const complete = () => {
      if (message) close();
      else {
        if (reply && options.reply()?.id === reply.id) options.clearReply();
        discard();
      }
    };
    try {
      if (to.type !== "dm") await appStore.distributeSenderKey(to.id);
      if (!valid() || (message && (original() !== message || to.id !== destination()?.id || to.name !== destination()?.name))) return;
      const common = { conversationId: to.id, expectedBinding: bindingArgs(current), progress };
      const sent = message ? await invoke<boolean>("forward_message", {
        ...common, sourceId, messageId: message.id, expectedText: message.text,
        expectedFiles: message.attachments?.map(a => a.mediaId) ?? [],
      }) : await invoke<boolean>("send_voice_message", { ...common, pcm: clip!.encode(), replyToId: reply?.id ?? null });
      if (valid()) {
        complete();
        if (!sent) toast.info("Transfer paused", "Resume it in Transfers.");
        else if (message) toast.success("Forwarded", to.name);
      }
      if (current === scope()) {
        if (appStore.activeConversationId() === to.id) void appStore.loadMessages(to.id);
        void appStore.loadConversations();
      }
    } catch (err) {
      if (!valid()) return;
      if (queued || /delivery unconfirmed/i.test(String(err))) {
        complete();
        toast.warning("Check delivery", "Check Transfers and the conversation before retrying.");
      } else toast.error("Unable to send", "Check your connection and the conversation’s encryption status.");
    } finally {
      options.transfers.finish(progress);
      if (valid()) setSending(false);
    }
  };
  const Microphone = () => <button class="vm-icon vm-mic" type="button" aria-label="Record voice message"
    title="Record voice message" disabled={!chat() || options.busy() || sending()} onClick={capture}><Mic size={17}/></button>;
  const Recorder = () => <Show when={stage()}>
    <div class="vm-rec vm-enter">
      <button class="vm-icon" type="button" disabled={sending()} aria-label="Discard recording" title="Discard recording"
        onClick={discard}><Trash2 size={16}/></button>
      <Show when={stage() !== "asking"} fallback={<span role="status">Waiting for microphone…</span>}>
        <Show when={stage() === "review"} fallback={<span class="vm-live" title="Recording"/>}>
          <button class="vm-icon" type="button" disabled={sending()} aria-label={playing() ? "Stop listening" : "Listen to recording"}
            onClick={listen}>{playing() ? <Square size={14}/> : <Play size={16}/>}</button>
        </Show>
        <strong>{duration(seconds())}</strong>
        <div class="vm-wave" aria-hidden="true"><For each={Array.from({length:52},(_,i)=>i)}>
          {i => <i style={{height: Math.max(3, Math.min(29, Math.sqrt(peaks()[i + peaks().length - 52] ?? 0) * 40)) + "px"}}/>}
        </For></div>
        <span>{stage() === "review" ? "Preview" : "2:00 max"}</span>
        <Show when={stage() === "review"} fallback={<button type="button" class="vm-icon vm-stop" title="Stop recording"
          aria-label="Stop recording" onClick={()=>clip?.stop()}><Square size={13} fill="currentColor"/></button>}>
          <button type="button" class="vm-icon vm-primary" disabled={sending() || options.busy()} aria-label="Send voice message"
            title="Send voice message" onClick={()=>void send()}>{sending() ? <LoaderCircle class="vm-spin" size={16}/> : <Send size={16}/>}</button>
        </Show>
      </Show>
    </div>
  </Show>;

  async function pixels(item: Item, large: boolean) {
    const current = scope();
    if (!current || chat() !== item.message.conversationId) throw Error("Preview unavailable");
    const image = await invoke<string>("preview_image", {
      conversationId: chat(), messageId: item.message.id, ordinal: item.file.ordinal, large,
      expectedBinding: bindingArgs(current),
    });
    return "data:image/jpeg;base64," + image;
  }
  const Thumb = (item: Item) => {
    let host!: HTMLSpanElement;
    const [url, show] = createSignal("");
    createEffect(() => {
      if (!chat() || !scope() || !stable(item.message) || !globalThis.IntersectionObserver) return;
      let request = 0, timer: ReturnType<typeof setTimeout>;
      const observer = new IntersectionObserver(([entry]) => {
        const ticket = ++request;
        clearTimeout(timer);
        if (!entry.isIntersecting) { show(""); return; }
        // Scrolling rapidly through history should not fetch every photo.
        timer = setTimeout(() => void pixels(item, false).then(value => {
          if (ticket === request) show(value);
        }).catch(() => {}), 180);
      }, { rootMargin: "80px" });
      observer.observe(host);
      onCleanup(() => { ++request; clearTimeout(timer); observer.disconnect(); show(""); });
    });
    return <span class="vm-thumb" ref={host}><Show when={url()} fallback={<Image size={23}/>}>
      <img src={url()} alt=""/>
    </Show></span>;
  };
  const save = (item: Item) => options.save(item.message, item.file.ordinal, item.file.fileName);
  const DownloadButton = (item: Item) => <button type="button" class="vm-icon" title="Save attachment"
    disabled={!!options.saving() || !stable(item.message) || !chat()} aria-label={"Save encrypted attachment " + item.file.fileName}
    onClick={() => save(item)}>
    {options.saving() === item.message.id + ":" + item.file.ordinal ? <LoaderCircle class="vm-spin" size={16}/> : <Download size={16}/>}
  </button>;
  const Attachment = (item: Item) => {
    const f = item.file;
    const view = playable(f);
    return <div class="vm-file" classList={{"vm-photo":photo(f)}}>
      <button class="vm-open" type="button" title={(view ? "Preview " : "Save ") + f.fileName}
        aria-label={(view ? "Preview " : "Save ") + describe(f)} disabled={!stable(item.message) || !chat() || (!view && !!options.saving())}
        onClick={()=>view ? select(key(item)) : save(item)}>
        <Show when={photo(f)}><Thumb {...item}/></Show>
        <span class="vm-meta">
          <span class="vm-type">{audio(f) ? <Play size={16} fill="currentColor"/> : video(f) ? <Video size={17}/> :
            photo(f) ? <Image size={17}/> : <FileText size={17}/>}</span>
          <span class="vm-label"><bdi>{describe(f)}</bdi>
            <small>{voice(f) ? duration(Math.max(0, f.plaintextSize - 44) / 32000) + " · " : ""}{options.size(f.plaintextSize)}
              {" · "}{view ? (audio(f) ? "Listen" : "Preview") : "Encrypted file"}</small>
          </span>
        </span>
      </button>
      <DownloadButton {...item}/>
    </div>;
  };
  const Viewer = (item: Item) => {
    const [src, show] = createSignal("");
    const [error, fail] = createSignal(false);
    const [attempt, retry] = createSignal(0);
    const [zoom, enlarge] = createSignal(false);
    let player: HTMLMediaElement | undefined;
    const f = item.file;
    createEffect(() => {
      attempt();
      let active = true, url = "";
      show(""); fail(false); enlarge(false);
      const load = photo(f) ? pixels(item, true) : appStore.createAttachmentMediaSource(item.message.id, f.ordinal);
      void load.then(value => {
        if (!photo(f)) url = value;
        if (active) show(value);
        else if (url) revoke(url);
      }).catch(() => { if (active) fail(true); });
      onCleanup(() => {
        active = false;
        if (player) {
          player.pause();
          player.removeAttribute("src");
          player.load();
          player = undefined;
        }
        if (url) revoke(url);
      });
    });
    return <div class="vm-view vm-enter">
      <div class="vm-stage" classList={{"vm-zoom":zoom()}} aria-live="polite">
        <Show when={!error()} fallback={<div class="vm-empty">Preview unavailable
          <button type="button" class="vm-button" onClick={()=>retry(n=>n+1)}><RotateCw size={14}/> Try again</button>
        </div>}>
          <Show when={src()} fallback={<LoaderCircle aria-label="Opening preview" class="vm-spin" size={24}/>}>
            {url => photo(f) ? <button type="button" class="vm-picture" onClick={()=>enlarge(!zoom())} aria-label="Toggle zoom">
              <img src={url()} alt={f.fileName} onLoad={e => {
                const image = e.currentTarget;
                image.style.setProperty("--zoom-width", Math.max(image.naturalWidth, image.clientWidth * 2) + "px");
              }} onError={()=>fail(true)}/></button> : video(f) ?
              <video ref={el=>player=el} controls preload="metadata" src={url()} onError={()=>fail(true)}/> :
              <div class="vm-sound"><AudioLines size={44}/><strong>{voice(f) ? "Voice message" : "Audio"}</strong>
                <audio ref={el=>player=el} controls preload="metadata" src={url()} onError={()=>fail(true)}/></div>}
          </Show>
        </Show>
      </div>
      <div class="vm-bar">
        <span class="vm-label"><bdi>{f.fileName}</bdi><small>{options.size(f.plaintextSize)} · <Lock size={10}/> Encrypted</small></span>
        <Show when={gallery().length > 1}>
          <button type="button" class="vm-icon" disabled={index() <= 0} aria-label="Previous attachment" onClick={()=>change(-1)}><ChevronLeft size={17}/></button>
          <span>{index()+1} / {gallery().length}</span>
          <button type="button" class="vm-icon" disabled={index()+1 >= gallery().length} aria-label="Next attachment" onClick={()=>change(1)}><ChevronRight size={17}/></button>
        </Show>
        <Show when={photo(f) && src() && !error()}>
          <button type="button" class="vm-icon" title="Toggle zoom" aria-label="Toggle image size" onClick={()=>enlarge(!zoom())}>
            {zoom() ? <Minimize2 size={16}/> : <Maximize2 size={16}/>}
          </button>
        </Show>
        <DownloadButton {...item}/>
      </div>
    </div>;
  };
  const Dialogs = () => <>
    <IslandDialog open={!!selected()} onClose={close} title="Media" icon={<Image size={18}/>} width={800}>
      <Show when={selected()} keyed>{id => {
        const item = gallery().find(entry => key(entry) === id);
        return item && <Viewer {...item}/>;
      }}</Show>
    </IslandDialog>
    <IslandDialog open={!!original()} onClose={close} closeDisabled={sending()} title="Forward message" icon={<Forward size={18}/>} width={440}>
      <Show when={original()}>{message => <div class="vm-forward">
        <div class="vm-excerpt"><bdi>{message().text.replace(/<@[0-9a-f-]{36}>/g,"@member")}</bdi>
          <For each={message().attachments}>{file=><small><FileText size={13}/><bdi>{describe(file)}</bdi> · {options.size(file.plaintextSize)}</small>}</For>
        </div>
        <Show when={!large()} fallback={<p>Forward up to 32 MiB per message.</p>}>
          <label><Search size={16}/><input type="search" placeholder="Find a Direct or Circle" aria-label="Find a Direct or Circle"
            disabled={sending()} value={query()} onInput={e=>{search(e.currentTarget.value); choose("");}}/></label>
          <div class="vm-targets">
            <For each={recipients().filter(c=>c.name.toLowerCase().includes(query().trim().toLowerCase()))}
              fallback={<p>No matching chats</p>}>{c=>
              <button type="button" aria-pressed={c.id===target()} disabled={sending()} onClick={()=>choose(c.id)}>
                <span class="vm-type">{c.type==="dm" ? <Lock size={15}/> : <Users size={16}/>}</span>
                <span class="vm-label"><bdi>{c.name}</bdi><small>{c.type==="dm" ? "Direct" : "Circle"} · {c.id.slice(0,8)}</small></span>
                <Show when={target()===c.id}><Check size={17}/></Show>
              </button>
            }</For>
          </div>
          <p>Sent as a new encrypted message. Sender details and replies stay here.</p>
          <button type="button" class="vm-button vm-primary" disabled={sending() || !destination() || options.busy()}
            onClick={()=>void send(message())}>{sending() ? <LoaderCircle class="vm-spin" size={16}/> : <Forward size={16}/>}
            <bdi>{destination() ? "Forward to " + destination()!.name : "Choose a chat"}</bdi>
          </button>
        </Show>
      </div>}</Show>
    </IslandDialog>
  </>;
  const Action = (props: { message: Message }) => <Show when={chat() && stable(props.message)}>
    <button type="button" disabled={sending()} aria-label="Forward message" title="Forward message"
      onClick={()=>forward(props.message)}><Forward size={15}/></button>
  </Show>;
  return { Attachment, Recorder, Microphone, Dialogs, Action, stage, open, forward,
    canForward: () => !!chat() && !sending() };
}
