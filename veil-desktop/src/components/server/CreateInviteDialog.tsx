import { invoke } from "@tauri-apps/api/core";
import { Component, createSignal, Show, createEffect } from "solid-js";
import { UserPlus, Copy, Check, Loader2, RefreshCw } from "lucide-solid";
import { appStore, captureUiSessionEpoch, isUiSessionEpochCurrent } from "@/stores/app";
import { IslandDialog, dlgStyles as ds } from "@/components/ui/IslandDialog";
import { IslandSelect } from "@/components/ui/IslandSelect";

interface Props {
  open: boolean;
  serverId: string;
  onClose: () => void;
}

const EXPIRY_OPTIONS: Array<{ label: string; secs: number }> = [
  { label: "30 minutes", secs: 30 * 60 },
  { label: "1 hour", secs: 60 * 60 },
  { label: "6 hours", secs: 6 * 60 * 60 },
  { label: "1 day", secs: 24 * 60 * 60 },
  { label: "7 days", secs: 7 * 24 * 60 * 60 },
];

const USES_OPTIONS: Array<{ label: string; max: number }> = [
  { label: "1 use", max: 1 },
  { label: "5 uses", max: 5 },
  { label: "25 uses", max: 25 },
  { label: "100 uses", max: 100 },
];

export const CreateInviteDialog: Component<Props> = (props) => {
  const [shareUrl, setShareUrl] = createSignal("");
  const [loading, setLoading] = createSignal(false);
  const [error, setError] = createSignal("");
  const [copied, setCopied] = createSignal(false);
  const [expirySecs, setExpirySecs] = createSignal(24 * 60 * 60);
  const [maxUses, setMaxUses] = createSignal(1);

  const generate = async () => {
    const sessionEpoch = captureUiSessionEpoch();
    setLoading(true); setError(""); setCopied(false);
    try {
      const inv = await appStore.createInvite(props.serverId, maxUses(), expirySecs());
      if (!isUiSessionEpochCurrent(sessionEpoch)) return;
      if (inv) setShareUrl(inv.share_url);
      else setError("Failed to create Veil Link");
    } catch (e) {
      if (isUiSessionEpochCurrent(sessionEpoch)) setError(String(e));
    } finally {
      if (isUiSessionEpochCurrent(sessionEpoch)) setLoading(false);
    }
  };

  createEffect(() => {
    if (!props.open) {
      setShareUrl("");
      setError("");
      setCopied(false);
      setLoading(false);
      return;
    }
  });

  const close = () => {
    if (loading()) return;
    setShareUrl(""); setError(""); setCopied(false);
    props.onClose();
  };

  const copy = async () => {
    const v = shareUrl();
    if (!v) return;
    const sessionEpoch = captureUiSessionEpoch();
    try {
      await invoke("copy_ephemeral", { text: v });
      if (!isUiSessionEpochCurrent(sessionEpoch)) return;
      setCopied(true);
      setTimeout(() => {
        if (isUiSessionEpochCurrent(sessionEpoch)) setCopied(false);
      }, 2000);
    } catch {
      if (isUiSessionEpochCurrent(sessionEpoch)) setError("Clipboard unavailable");
    }
  };

  const copyBtn = () => {
    const enabled = !!shareUrl() && !loading();
    return {
      display: "flex" as const, "align-items": "center" as const, "justify-content": "center" as const,
      gap: "6px",
      padding: "0 14px", height: "38px",
      "border-radius": "8px",
      "font-size": "13px", "font-weight": "600",
      background: copied()
        ? "var(--veil-success-border)"
        : enabled
          ? "var(--veil-accent)"
          : "color-mix(in srgb, var(--veil-text-strong) 4%, transparent)",
      color: copied() ? "var(--veil-success)" : enabled ? "var(--veil-on-accent)" : "var(--veil-text-faint)",
      border: "none",
      cursor: enabled ? "pointer" : "not-allowed",
      "white-space": "nowrap" as const,
      transition: "background 0.15s",
      "font-family": "inherit",
    };
  };

  return (
    <IslandDialog
      open={props.open}
      onClose={close}
      title="Create Veil Link"
      icon={<UserPlus size={15} />}
      accent="var(--veil-accent)"
      width={460}
      closeDisabled={loading()}
    >
      <div style={ds.fieldGroup}>
        {/* Veil Link is revealed once and is not re-listed by the server. */}
        <div>
          <label style={ds.label}>Veil Link · shown once</label>
          <div style={{ display: "flex", "align-items": "stretch", gap: "8px" }}>
            <div style={{
              flex: "1", "min-width": "0", display: "flex", "align-items": "center",
              padding: "0 12px", height: "38px",
              "border-radius": "8px",
              background: "var(--veil-control)",
              border: "1px solid var(--veil-border)",
              "font-size": "13px", color: "var(--veil-text)",
              "font-family": "ui-monospace, SFMono-Regular, Menlo, monospace",
              overflow: "hidden",
            }}>
              <Show when={!loading()} fallback={<Loader2 size={14} class="animate-spin" />}>
                <span style={{ "white-space": "nowrap", overflow: "hidden", "text-overflow": "ellipsis" }}>
                  {shareUrl() || "Choose limits, then create a link"}
                </span>
              </Show>
            </div>
            <button style={copyBtn()} onClick={copy} disabled={!shareUrl() || loading()}>
              <Show when={copied()} fallback={<Copy size={13} />}>
                <Check size={13} />
              </Show>
              {copied() ? "Copied" : "Copy"}
            </button>
          </div>
        </div>

        {/* Options */}
        <div style={{ display: "grid", "grid-template-columns": "1fr 1fr", gap: "10px" }}>
          <div>
            <label style={ds.label}>Expires after</label>
            <IslandSelect
              value={expirySecs()}
              options={EXPIRY_OPTIONS.map((o) => ({ value: o.secs, label: o.label }))}
              onChange={setExpirySecs}
            />
          </div>
          <div>
            <label style={ds.label}>Max uses</label>
            <IslandSelect
              value={maxUses()}
              options={USES_OPTIONS.map((o) => ({ value: o.max, label: o.label }))}
              onChange={setMaxUses}
            />
          </div>
        </div>

        <Show when={error()}>
          <div style={ds.errorBox}>{error()}</div>
        </Show>

        <button style={ds.secondaryBtn(!loading())} onClick={generate} disabled={loading()}>
          <Show when={loading()} fallback={<RefreshCw size={13} />}>
            <Loader2 size={14} class="animate-spin" />
          </Show>
          {shareUrl() ? "Create Another Link" : "Create Veil Link"}
        </button>
      </div>
    </IslandDialog>
  );
};
