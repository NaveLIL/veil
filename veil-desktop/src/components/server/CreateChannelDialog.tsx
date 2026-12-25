import { type Component, createSignal, createUniqueId, For, onCleanup, Show } from "solid-js";
import { Hash, Folder, ArrowRight, Loader2 } from "lucide-solid";
import { appStore, type Channel, captureUiSessionEpoch, isUiSessionEpochCurrent } from "@/stores/app";
import { IslandDialog, dlgStyles as ds } from "@/components/ui/IslandDialog";

interface Props {
  serverId: string;
  category?: { id: string; name: string };
  onClose: () => void;
  onRoomCreated: (room: Channel) => void;
}

type ChannelType = 0 | 2;

const TYPES: Array<{ value: ChannelType; label: string; icon: typeof Hash; description: string }> = [
  { value: 0, label: "Text Room", icon: Hash, description: "A separate encrypted Sender Keys security domain" },
  { value: 2, label: "Category", icon: Folder, description: "Organize Rooms without creating another conversation" },
];

function normalizeName(s: string, type: ChannelType): string {
  const trimmed = s.trim();
  if (type === 2) return trimmed;
  return trimmed.toLowerCase().replace(/\s+/g, "-").replace(/[^a-z0-9-_]/g, "");
}

export const CreateChannelDialog: Component<Props> = (props) => {
  const [name, setName] = createSignal("");
  const [type, setType] = createSignal<ChannelType>(0);
  const [loading, setLoading] = createSignal(false);
  const [error, setError] = createSignal("");
  const nameId = createUniqueId();
  const title = () => type() === 2 ? "Create Category" : "Create Room";
  const finalName = () => normalizeName(name(), type());
  let closed = false;

  onCleanup(() => { closed = true; });

  const handleCreate = async (event: SubmitEvent) => {
    event.preventDefault();
    const n = finalName();
    if (!n || loading()) return;
    const sessionEpoch = captureUiSessionEpoch();
    const isCurrent = () => !closed && isUiSessionEpochCurrent(sessionEpoch);
    setLoading(true); setError("");
    try {
      const ch = await appStore.createChannel(props.serverId, n, type(), props.category?.id);
      if (!isCurrent()) return;
      if (!ch) {
        setError("Your session is unavailable. Reconnect and try again.");
        return;
      }
      if (ch.channelType === 0) props.onRoomCreated(ch);
      props.onClose();
    } catch (e) {
      if (isCurrent()) setError(String(e));
    } finally {
      if (isCurrent()) setLoading(false);
    }
  };

  const typeBtn = (active: boolean) => ({
    display: "flex" as const, "align-items": "center" as const, gap: "10px",
    width: "100%", padding: "9px 12px",
    "border-radius": "8px",
    background: active
      ? "color-mix(in srgb, var(--veil-accent) 12%, transparent)"
      : "color-mix(in srgb, var(--veil-text-strong) 3%, transparent)",
    border: `1px solid ${active ? "color-mix(in srgb, var(--veil-accent) 35%, transparent)" : "var(--veil-border)"}`,
    color: active ? "var(--veil-accent)" : "var(--veil-text-muted)",
    cursor: "pointer", "text-align": "left" as const,
    transition: "background 0.15s, border-color 0.15s, color 0.15s",
    "font-family": "inherit",
  });

  return (
    <IslandDialog
      open
      onClose={props.onClose}
      title={title()}
      icon={type() === 2 ? <Folder size={15} /> : <Hash size={15} />}
      accent="var(--veil-success)"
      closeDisabled={loading()}
    >
      <form style={ds.fieldGroup} onSubmit={handleCreate}>
        <Show when={props.category} fallback={
          <div>
            <div style={ds.label}>Room type</div>
            <div role="group" aria-label="Room type" style={{ display: "flex", "flex-direction": "column", gap: "6px" }}>
              <For each={TYPES}>
                {(t) => (
                  <button type="button" aria-pressed={type() === t.value} disabled={loading()} style={typeBtn(type() === t.value)} onClick={() => { setType(t.value); setError(""); }}>
                    <t.icon size={15} style={{ "flex-shrink": "0" }} aria-hidden="true" />
                    <div style={{ flex: "1", "min-width": "0" }}>
                      <div style={{ "font-size": "13px", "font-weight": "500", color: type() === t.value ? "var(--veil-accent)" : "var(--veil-text)" }}>{t.label}</div>
                      <div style={{ "font-size": "11px", color: "var(--veil-text-muted)", "margin-top": "1px" }}>{t.description}</div>
                    </div>
                  </button>
                )}
              </For>
            </div>
          </div>
        }>
          {(category) => (
            <div style={{ color: "var(--veil-text-muted)", "font-size": "12px", "overflow-wrap": "anywhere" }}>
              Category <bdi>{category().name}</bdi>
            </div>
          )}
        </Show>

        <div>
          <label for={nameId} style={ds.label}>{type() === 0 ? "Room name" : "Category name"}</label>
          <div style={{ position: "relative" }}>
            <Show when={type() === 0}>
              <span style={{
                position: "absolute", left: "12px", top: "50%",
                transform: "translateY(-50%)", color: "var(--veil-text-faint)", "font-size": "13px",
                "pointer-events": "none",
              }}>#</span>
            </Show>
            <input
              id={nameId}
              style={{ ...ds.input(!!error()), "padding-left": type() === 0 ? "24px" : "12px" }}
              placeholder={type() === 0 ? "new-room" : "CATEGORY NAME"}
              value={name()}
              onInput={(e) => { setName(e.currentTarget.value); setError(""); }}
              disabled={loading()}
              maxLength={80}
              autofocus
            />
          </div>
        </div>

        <Show when={error()}>
          <div role="alert" style={ds.errorBox}>{error()}</div>
        </Show>

        <button
          type="submit"
          style={ds.primaryBtn(!!finalName() && !loading(), "var(--veil-success)")}
          disabled={loading() || !finalName()}
        >
          <Show when={loading()} fallback={<>{title()} <ArrowRight size={14} /></>}>
            <Loader2 size={14} class="animate-spin" /> Creating…
          </Show>
        </button>
      </form>
    </IslandDialog>
  );
};
