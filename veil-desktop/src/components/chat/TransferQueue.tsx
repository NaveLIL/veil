import { For, Show, createEffect, createSignal, onCleanup, untrack } from "solid-js";
import { Channel, invoke } from "@tauri-apps/api/core";
import { ArrowDownToLine, ArrowUpFromLine, Pause, Play, X } from "lucide-solid";
import { appStore, type AttachmentProgress, type TransferEntry } from "@/stores/app";
import { toast } from "@/components/ui/toast";
import "./transfer-queue.css";

type Row = TransferEntry & { stage?: AttachmentProgress["stage"]; localPercent?: number };
type Progress = Channel<AttachmentProgress>;

const ready = () => appStore.connected() && !appStore.originTransitioning()
  && !appStore.bindingTransitioning() && !!appStore.authenticatedServerScope();

export function createTransferQueue() {
  const [rows, setRows] = createSignal<Row[]>([]);
  const channels = new Map<Progress, string>();
  const attempted = new Set<string>();
  let owner: { userId: string; canonicalServerOrigin: string } | undefined;
  let version = 0;
  let reload: ReturnType<typeof setTimeout> | undefined;

  const clear = () => {
    ++version;
    owner = undefined;
    clearTimeout(reload);
    attempted.clear();
    channels.clear();
    setRows([]);
  };
  onCleanup(clear);

  const update = (channel: Progress, change: AttachmentProgress) => {
    if (!owner) return;
    if (change.entry) channels.set(channel, change.entry.id);
    const id = channels.get(channel);
    if (!id) return;
    setRows(previous => {
      const row = previous.find(item => item.id === id);
      const entry = change.entry ?? row;
      if (change.stage === "Paused" && change.entry) {
        return previous.map(item => item.id === id ? change.entry! : item);
      }
      if (!entry || row?.status === "stopping" || row?.status === "paused") return previous;
      // Never rewind the network bar while rechecking the source or opening
      // an authenticated download. The small indicator tracks local work.
      const local = change.stage === "Preparing" || change.stage === "Verifying";
      const previousPercent = row?.index === entry.index ? row.percent : entry.percent;
      const next: Row = {
        ...entry, status: "running", stage: change.stage,
        percent: local || change.stage === "Reconnecting" ? previousPercent
          : Math.max(previousPercent, change.percent),
        localPercent: local ? change.percent : undefined,
      };
      return row ? previous.map(item => item.id === id ? next : item) : [...previous, next];
    });
  };

  const refresh = async () => {
    if (!ready() || !owner) return;
    const ticket = ++version;
    clearTimeout(reload);
    try {
      const entries = await appStore.listAttachmentTransfers();
      if (ticket !== version || !entries) return;
      const live = new Set(channels.values());
      for (const id of attempted) if (!entries.some(entry => entry.id === id)) attempted.delete(id);
      setRows(previous => {
        const next = entries.map(entry => {
          const row = previous.find(item => item.id === entry.id);
          return row && live.has(entry.id) && entry.status === "running" ? row : entry;
        });
        // An initial Queued event may have raced this snapshot.
        return [...next, ...previous.filter(item => live.has(item.id) && !entries.some(e => e.id === item.id))];
      });
      const pending = entries.find(entry => entry.status === "waiting" && !live.has(entry.id) && !attempted.has(entry.id));
      if (pending && !entries.some(entry => entry.status === "running")) {
        attempted.add(pending.id);
        void resume(pending, true);
      }
      // A webview reload can detach a channel while native work continues.
      if (entries.some(entry => !live.has(entry.id) && ["running", "stopping"].includes(entry.status))) {
        reload = setTimeout(refresh, 850);
      }
    } catch (error) {
      if (ticket === version && ready()) toast.error("Transfers unavailable", String(error));
    }
  };

  const finish = (channel: Progress) => {
    channels.delete(channel);
    void refresh();
  };

  const resume = async (row: Row, automatic = false) => {
    if (!ready() || [...channels.values()].includes(row.id)) return;
    const channel = new Channel<AttachmentProgress>();
    channels.set(channel, row.id);
    channel.onmessage = change => { if (channels.has(channel)) update(channel, change); };
    setRows(previous => previous.map(item => item.id === row.id ? { ...item, status: "running", stage: "Queued" } : item));
    try {
      const done = await appStore.resumeAttachmentTransfer(row, automatic, channel);
      if (done && channels.has(channel)) toast.success(row.upload ? "Attachment sent" : "Attachment saved", row.name);
    } catch (error) {
      if (channels.has(channel) && ready()) toast.error("Transfer interrupted", String(error));
    } finally {
      if (channels.has(channel)) finish(channel);
    }
  };

  const stop = async (row: Row, action: "pause" | "cancel") => {
    const account = owner;
    if (!account) return;
    setRows(previous => previous.map(item => item.id === row.id ? { ...item, status: "stopping" } : item));
    try {
      await invoke("control_attachment_transfer", {
        id: row.id, action, expectedUserId: account.userId, expectedServerOrigin: account.canonicalServerOrigin,
      });
      if (owner !== account) return;
      setRows(previous => action === "cancel" ? previous.filter(item => item.id !== row.id)
        : previous.map(item => item.id === row.id ? { ...item, status: "paused" } : item));
    } catch (error) {
      if (owner === account) toast.error("Could not update transfer", String(error));
    } finally {
      if (owner === account) void refresh();
    }
  };

  let epoch = appStore.originEpoch();
  createEffect(() => {
    const scope = appStore.authenticatedServerScope();
    const changed = epoch !== appStore.originEpoch() || appStore.screen() === "locked"
      || (scope && owner && (scope.userId !== owner.userId || scope.canonicalServerOrigin !== owner.canonicalServerOrigin));
    epoch = appStore.originEpoch();
    if (changed) clear();
    if (scope && ready() && appStore.screen() === "chat") {
      owner ??= scope;
      untrack(() => void refresh());
    }
  });
  return { rows, update, finish, stop, resume };
}

function label(row: Row) {
  switch (row.status) {
    case "paused": return "Paused";
    case "failed": return "Interrupted";
    case "publishing": return "Check delivery in chat";
    case "confirm": return "Check group before resuming";
    case "waiting": return "Queued";
    case "stopping": return "Stopping…";
    case "running": return row.stage === "Reconnecting"
      ? `${row.upload ? "Upload" : "Download"} · Reconnecting…`
      : row.stage ?? (row.upload ? "Uploading" : "Downloading");
  }
}

export function TransferQueue(props: { queue: ReturnType<typeof createTransferQueue> }) {
  const queue = props.queue;
  return (
    <Show when={queue.rows().length}>
      <section aria-label="File transfers" class="transfer-queue">
        <For each={queue.rows().map(row => row.id)}>{id => {
          const row = () => queue.rows().find(item => item.id === id)!;
          const running = () => row().status === "running";
          const stopping = () => row().status === "stopping";
          const uncertain = () => row().status === "publishing";
          const name = () => row().name.replace(/[\u202a-\u202e\u2066-\u2069\u0000-\u001f]/gu, "");
          const local = () => running() && row().localPercent !== undefined;
          const action = () => running() ? "Pause" : row().status === "failed" ? "Retry" : "Resume";
          const dismiss = () => uncertain() ? "Dismiss" : "Cancel";
          return (
            <div class="transfer-row" data-status={row().status}>
              <span class="transfer-direction" aria-hidden="true">
                <Show when={local()}>
                  <svg viewBox="0 0 32 32" class="transfer-local">
                    <circle cx="16" cy="16" r="14" pathLength="100" stroke-dasharray="100"
                      stroke-dashoffset={100 - (row().localPercent ?? 0)} />
                  </svg>
                </Show>
                <Show when={row().upload} fallback={<ArrowDownToLine size={17} />}><ArrowUpFromLine size={17} /></Show>
              </span>
              <div class="transfer-details">
                <div class="transfer-heading">
                  <bdi title={name()}>{name()}</bdi>
                  <Show when={row().count > 1}><span>{row().index + 1}/{row().count}</span></Show>
                  <span role="status">{label(row())}</span>
                  <span class="transfer-percent">{local() ? row().localPercent : row().percent}%</span>
                </div>
                <progress aria-label={row().upload ? "File upload" : "File download"} value={row().percent} max={100} />
              </div>
              <Show when={!uncertain()}>
                <button type="button" aria-label={`${action()} ${name()}`} title={action()}
                  disabled={stopping() || (!running() && !ready())}
                  onClick={() => running() ? void queue.stop(row(), "pause") : void queue.resume(row())}>
                  <Show when={running()} fallback={<Play size={15} fill="currentColor" />}>
                    <Pause size={15} fill="currentColor" />
                  </Show>
                </button>
              </Show>
              <button class="transfer-cancel" type="button" aria-label={`${dismiss()} ${name()}`}
                title={dismiss()} disabled={stopping()} onClick={() => void queue.stop(row(), "cancel")}>
                <X size={17} />
              </button>
            </div>
          );
        }}</For>
      </section>
    </Show>
  );
}
