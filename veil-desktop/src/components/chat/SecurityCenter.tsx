import {
  createEffect,
  createMemo,
  createSignal,
  For,
  onCleanup,
  onMount,
  Show,
  type JSX,
} from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import {
  ChevronDown,
  Monitor,
  ShieldCheck,
  ShieldAlert,
  RefreshCw,
  Fingerprint,
  ScanEye,
  LockKeyhole,
  History,
  KeyRound,
} from "lucide-solid";
import {
  appStore,
  captureUiSessionEpoch,
  isUiSessionEpochCurrent,
  type Conversation,
} from "@/stores/app";
import { toast } from "@/components/ui/toast";
import "./security-center.css";

type Guard = { windows: boolean; linked: boolean; hello: boolean; capture: boolean };
type Audience = "everyone" | "friends" | "nobody";
type Policy = {
  direct: Audience;
  circle: Audience;
  requests: boolean;
  presence: boolean;
  revision: number;
};
type Device = { device: string; seen: string; online: boolean; status: number; name: string };
type Event = { device: string; kind: "linked" | "login" | "revoked"; at: string };
type Report = {
  current: string;
  devices: Device[];
  events: Event[];
  privacy: Policy;
  reads: boolean;
  verified: boolean;
};
const audiences = { everyone: "Everyone", friends: "Friends only", nobody: "Nobody" };
const actions = { linked: "Device added", login: "Connected", revoked: "Device revoked" };
const id = (s: unknown) => typeof s === "string" && /^[a-f0-9]{32}$/.test(s);
function date(value: string) {
  return Number.isFinite(Date.parse(value))
    ? new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
    : "Time unavailable";
}

export function validateReport(r: Report): Report {
  if (
    !r ||
    !id(r.current) ||
    typeof r.reads !== "boolean" ||
    typeof r.verified !== "boolean" ||
    !Array.isArray(r.devices) ||
    r.devices.length > 256 ||
    !r.devices.some((d) => d.device === r.current && d.status === 1) ||
    new Set(r.devices.map((d) => d.device)).size !== r.devices.length ||
    r.devices.some(
      (d) =>
        !id(d.device) ||
        ![1, 2, 3, 4].includes(d.status) ||
        typeof d.online !== "boolean" ||
        typeof d.name !== "string" ||
        typeof d.seen !== "string",
    ) ||
    !Array.isArray(r.events) ||
    r.events.length > 50 ||
    r.events.some(
      (e) =>
        !id(e.device) ||
        !Object.prototype.hasOwnProperty.call(actions, e.kind) ||
        typeof e.at !== "string",
    ) ||
    !Number.isSafeInteger(r.privacy?.revision) ||
    r.privacy.revision < 0 ||
    typeof r.privacy.presence !== "boolean" ||
    typeof r.privacy.requests !== "boolean" ||
    ![r.privacy.direct, r.privacy.circle].every((v) =>
      Object.prototype.hasOwnProperty.call(audiences, v),
    )
  ) {
    throw new Error("Account overview unavailable");
  }
  return r;
}

function scope() {
  return appStore.connected() && !appStore.bindingTransitioning()
    ? appStore.authenticatedServerScope()
    : null;
}
async function request<T>(cmd: string, args: Record<string, unknown> = {}) {
  const active = scope(),
    epoch = captureUiSessionEpoch();
  if (!active) throw new Error("Offline");
  const result = await invoke<T>(cmd, {
    ...args,
    expectedServerOrigin: active.canonicalServerOrigin,
    expectedBindingGeneration: active.bindingGeneration,
  });
  if (scope() !== active || !isUiSessionEpochCurrent(epoch)) throw new Error("Session changed");
  return result;
}

// Keep one device inventory in memory across reconnects. No device ID is persisted in the WebView.
export function DeviceAlerts() {
  let lastDevice = "";
  let known = new Set<string>();
  createEffect(() => {
    const active = scope();
    if (!active) return;
    let stopped = false,
      running = false;
    const check = async () => {
      if (running || stopped || document.hidden) return;
      running = true;
      try {
        const result = validateReport(await request<Report>("account_security"));
        if (stopped) return;
        const owner = active.canonicalServerOrigin + "/" + result.current;
        if (owner !== lastDevice) {
          lastDevice = owner;
          known.clear();
        }
        const other = result.devices.filter((d) => d.status === 1 && d.device !== result.current);
        if (other.some((d) => !known.has(d.device))) {
          toast.info("Another device is registered. Review it in Settings → Security.");
        }
        known = new Set(other.map((d) => d.device));
      } catch {
        /* Older or offline nodes have no current inventory. */
      } finally {
        running = false;
      }
    };
    void check();
    const timer = setInterval(check, 60000);
    document.addEventListener("visibilitychange", check);
    onCleanup(() => {
      stopped = true;
      clearInterval(timer);
      document.removeEventListener("visibilitychange", check);
    });
  });
  return null;
}

export function TrustMark(props: {
  chat: Conversation;
  version: unknown;
  open: (el: HTMLButtonElement) => void;
}) {
  const [status, setStatus] = createSignal("");
  createEffect(() => {
    const { peerUserId, peerKey, serverOrigin } = props.chat;
    void props.version;
    const notice = appStore.identityChangeNotice();
    setStatus("");
    if (!peerKey || !peerUserId || !serverOrigin) return;
    let stale = false;
    onCleanup(() => {
      stale = true;
    });
    if (notice?.canonicalServerOrigin === serverOrigin && notice.userId === peerUserId) {
      setStatus("identity_changed");
      return;
    }
    void appStore
      .loadCachedIdentityVerification(peerUserId, peerKey, serverOrigin)
      .then((v) => {
        if (!stale) setStatus(v.proofState);
      })
      .catch(() => {});
  });
  return (
    <Show when={status()}>
      <button
        type="button"
        class="veil-trust-mark"
        data-state={status()}
        onClick={(e) => props.open(e.currentTarget)}
        title="Review contact fingerprint"
      >
        {status() === "identity_changed" ? (
          <>
            <ShieldAlert size={12} /> Key changed
          </>
        ) : status() === "verified_on_this_device" ? (
          <>
            <ShieldCheck size={12} /> Verified here
          </>
        ) : (
          <>
            <Fingerprint size={12} /> Compare
          </>
        )}
      </button>
    </Show>
  );
}

function Toggle(props: {
  label: string;
  note: string;
  on: boolean;
  disabled?: boolean;
  change: () => void;
  icon?: JSX.Element;
}) {
  return (
    <button
      type="button"
      class="guard-row"
      role="switch"
      aria-checked={props.on}
      disabled={props.disabled}
      onClick={props.change}
    >
      {props.icon}
      <span>
        <b>{props.label}</b>
        <small>{props.note}</small>
      </span>
      <i class="guard-switch" />
    </button>
  );
}

function PinAction(props: {
  label: string;
  disabled: boolean;
  run: (pin: string) => Promise<void>;
  danger?: boolean;
}) {
  const [pin, setPin] = createSignal("");
  return (
    <form
      class="guard-pin"
      onSubmit={(e) => {
        e.preventDefault();
        const value = pin();
        setPin("");
        void props.run(value);
      }}
    >
      <input
        required
        autocomplete="off"
        type="password"
        aria-label="Current device PIN"
        placeholder="Current PIN"
        inputmode="numeric"
        maxLength={12}
        value={pin()}
        onInput={(e) => setPin(e.currentTarget.value.replace(/\D/g, ""))}
      />
      <button
        type="submit"
        classList={{ "guard-danger": props.danger }}
        disabled={props.disabled || pin().length < 6}
      >
        {props.label}
      </button>
    </form>
  );
}

export function SecurityCenter(props: { hasPin: boolean; privacy?: boolean }) {
  const [report, setReport] = createSignal<Report>();
  const [guard, setGuard] = createSignal<Guard>();
  const [expanded, setExpanded] = createSignal("");
  const [pending, setPending] = createSignal(false);
  const [note, setNote] = createSignal("");
  const [confirmRevoke, setConfirmRevoke] = createSignal(false);
  const [words, setWords] = createSignal<string[]>([]);
  const [positions, setPositions] = createSignal<number[]>([]);
  const [backup, setBackup] = createSignal("");
  let generation = 0;
  onCleanup(() => {
    generation++;
    setWords([]);
  });
  const reload = async () => {
    const g = ++generation;
    setPending(true);
    setNote("");
    try {
      const data = validateReport(await request<Report>("account_security"));
      if (g === generation) setReport(data);
    } catch {
      if (g === generation)
        setNote("Could not refresh account security. Check your connection and try again.");
    } finally {
      if (g === generation) setPending(false);
    }
  };
  createEffect(() => {
    const active = scope();
    generation++;
    setReport(undefined);
    setExpanded("");
    setNote("");
    setPending(false);
    setWords([]);
    setBackup("");
    setConfirmRevoke(false);
    if (active) void reload();
  });
  const refreshGuard = async () => setGuard(await invoke<Guard>("desktop_guard_status"));
  createEffect(() => {
    if (expanded() !== "backup") {
      setWords([]);
      setBackup("");
    }
  });
  onMount(() => {
    void refreshGuard().catch(() => {});
  });
  const blocked = createMemo(() =>
    appStore
      .conversations()
      .filter(
        (c) => c.type === "dm" && c.direct?.blocked && c.serverOrigin === scope()?.canonicalServerOrigin,
      ),
  );
  async function run(fn: () => Promise<unknown>, success: string, refresh = true) {
    if (pending()) return;
    const g = generation;
    setPending(true);
    setNote("");
    try {
      await fn();
      if (g !== generation) return;
      setExpanded("");
      setConfirmRevoke(false);
      if (refresh) await reload();
      else await refreshGuard();
      if (!note()) setNote(success);
    } catch {
      if (g === generation)
        setNote("Action not confirmed. Check your PIN or refresh before trying again.");
    } finally {
      if (g === generation) setPending(false);
    }
  }
  const update = (p: Partial<Policy>) =>
    run(async () => {
      const policy = { ...report()!.privacy, ...p };
      await request("set_contact_policy", { policy });
      if (p.presence) void appStore.sendPresence(1).catch(() => {});
    }, "Contact settings saved");
  const local = (reads: boolean, verified: boolean) =>
    run(() => request("set_local_privacy", { reads, verified }), "Saved on this device");
  const challenge = () => {
    const set = new Set<number>();
    while (set.size < 3) set.add(crypto.getRandomValues(new Uint8Array(1))[0] % 12);
    setWords([]);
    setBackup("");
    setPositions([...set].sort((a, b) => a - b));
  };
  return (
    <section class="veil-guard" aria-label={props.privacy ? "Contact controls" : "Device security"}>
      <div class="guard-head">
        <div>
          <strong>{props.privacy ? "Who can reach you" : "Your devices"}</strong>
          <small>{scope()?.canonicalServerOrigin ?? "Connect to review account settings"}</small>
        </div>
        <button
          class="guard-refresh"
          aria-label="Refresh security overview"
          disabled={!scope() || pending()}
          onClick={() => void reload()}
        >
          <RefreshCw size={15} />
        </button>
      </div>
      <Show when={pending() && !report()}>
        <p role="status">Checking with your node…</p>
      </Show>
      <Show when={report()}>
        {(r) => (
          <Show
            when={props.privacy}
            fallback={
              <>
                <For each={r().devices}>
                  {(d) => {
                    const current = d.device === r().current;
                    const open = () => expanded() === d.device;
                    return (
                      <div class="guard-device">
                        <button
                          type="button"
                          class="guard-row"
                          aria-expanded={open()}
                          onClick={() => {
                            setConfirmRevoke(false);
                            setExpanded(open() ? "" : d.device);
                          }}
                        >
                          <span class="guard-glyph" classList={{ live: d.online && d.status === 1 }}>
                            <Monitor size={18} />
                          </span>
                          <span>
                            <b>{current ? "This device" : <bdi>{d.name || "Other device"}</bdi>}</b>
                            <small>
                              {d.status === 3
                                ? "Revoked"
                                : d.status !== 1
                                  ? "Inactive"
                                  : d.online
                                    ? "Connected"
                                    : "Last connection " + date(d.seen)}
                            </small>
                          </span>
                          <ChevronDown size={15} />
                        </button>
                        <Show when={open()}>
                          <div class="guard-detail">
                            <small>Device ID</small>
                            <code>{d.device}</code>
                            <small>Last sign-in · {date(d.seen)}</small>
                            <Show when={!current && (d.status === 1 || d.status === 2)}>
                              <p>
                                Revoking closes this device's live connections and prevents this device
                                ID from reconnecting. It cannot erase downloaded messages or invalidate a
                                copied recovery phrase.
                              </p>
                              <Show
                                when={props.hasPin}
                                fallback={<small>Set a PIN below to revoke a device.</small>}
                              >
                                <Show
                                  when={confirmRevoke()}
                                  fallback={
                                    <button class="guard-danger" onClick={() => setConfirmRevoke(true)}>
                                      Revoke device…
                                    </button>
                                  }
                                >
                                  <PinAction
                                    label="Revoke permanently"
                                    danger
                                    disabled={pending()}
                                    run={(pin) =>
                                      run(
                                        () => request("revoke_device", { device: d.device, pin }),
                                        "Device revoked",
                                      )
                                    }
                                  />
                                </Show>
                              </Show>
                            </Show>
                          </div>
                        </Show>
                      </div>
                    );
                  }}
                </For>
                <button
                  class="guard-row"
                  aria-expanded={expanded() === "events"}
                  onClick={() => setExpanded(expanded() === "events" ? "" : "events")}
                >
                  <History size={18} />
                  <span>
                    <b>Recent activity</b>
                    <small>Last 50 connections and device changes</small>
                  </span>
                  <ChevronDown size={15} />
                </button>
                <Show when={expanded() === "events"}>
                  <ol class="guard-log">
                    <For each={r().events} fallback={<li>No activity recorded yet</li>}>
                      {(event) => (
                        <li>
                          <b>{actions[event.kind]}</b> ·{" "}
                          {event.device === r().current ? "This device" : event.device.slice(-8)}
                          <small>{date(event.at)}</small>
                        </li>
                      )}
                    </For>
                  </ol>
                </Show>
              </>
            }
          >
            <For each={["direct", "circle"] as const}>
              {(key) => (
                <label class="guard-row">
                  <span>
                    <b>{key === "direct" ? "Start a new Direct" : "Add me to a Circle"}</b>
                  </span>
                  <select
                    disabled={pending()}
                    value={r().privacy[key]}
                    onChange={(e) => {
                      const v = e.currentTarget.value as Audience;
                      e.currentTarget.value = r().privacy[key];
                      void update({ [key]: v });
                    }}
                  >
                    <For each={Object.keys(audiences) as Audience[]}>
                      {(v) => <option value={v}>{audiences[v]}</option>}
                    </For>
                  </select>
                </label>
              )}
            </For>
            <Toggle
              on={r().privacy.requests}
              disabled={pending()}
              change={() => void update({ requests: !r().privacy.requests })}
              label="Friend requests"
              note="Allow new requests on this account"
            />
            <Toggle
              on={r().privacy.presence}
              disabled={pending()}
              change={() => void update({ presence: !r().privacy.presence })}
              label="Show when online"
              note="Share availability with friends"
            />
            <div class="guard-head">
              <strong>On this device</strong>
            </div>
            <Toggle
              on={r().reads}
              disabled={pending()}
              change={() => void local(!r().reads, r().verified)}
              label="Read receipts"
              note="For new reads in Direct and Circle. Pending messages may still be delivered."
            />
            <Toggle
              on={r().verified}
              disabled={pending()}
              change={() => void local(r().reads, !r().verified)}
              label="Verified contacts only"
              note="Require a confirmed fingerprint before sending in Direct"
            />
            <div class="guard-head">
              <strong>Blocked Direct chats</strong>
            </div>
            <For each={blocked()} fallback={<small>No blocked chats on this device</small>}>
              {(c) => (
                <div class="guard-row">
                  <span>
                    <bdi>{c.name}</bdi>
                  </span>
                  <button
                    disabled={pending()}
                    onClick={() =>
                      void run(() => appStore.setDirectPreference(c, "unblock"), "Chat unblocked", false)
                    }
                  >
                    Unblock
                  </button>
                </div>
              )}
            </For>
          </Show>
        )}
      </Show>
      <Show when={!props.privacy}>
        <Show when={guard()?.windows}>
          <div class="guard-head">
            <strong>Windows</strong>
          </div>
          <div class="guard-row">
            <LockKeyhole size={18} />
            <span>
              <b>Lock with Windows</b>
              <small>
                {!guard()?.linked
                  ? "Session notifications unavailable"
                  : props.hasPin
                    ? "Enabled for Windows lock and disconnect"
                    : "Set a PIN to enable automatic locking"}
              </small>
            </span>
          </div>
          <Toggle
            icon={<ScanEye size={18} />}
            on={!!guard()?.capture}
            disabled={pending()}
            label="Screen sharing shield"
            note="Ask Windows to hide Veil from supported capture tools until exit"
            change={() =>
              void run(
                () => invoke("set_capture_shield", { enabled: !guard()?.capture }),
                "Screen sharing preference updated",
                false,
              )
            }
          />
          <button
            class="guard-row"
            disabled={!props.hasPin || !guard()?.linked}
            aria-expanded={expanded() === "hello"}
            onClick={() => setExpanded(expanded() === "hello" ? "" : "hello")}
          >
            <Fingerprint size={18} />
            <span>
              <b>Windows Hello</b>
              <small>
                {!props.hasPin
                  ? "Set a PIN first"
                  : guard()?.hello
                    ? "Enabled on this PC"
                    : "Use Windows verification to unlock Veil"}
              </small>
            </span>
            <ChevronDown size={15} />
          </button>
          <Show when={expanded() === "hello" && props.hasPin}>
            <PinAction
              label={guard()?.hello ? "Disable Hello" : "Enable Hello"}
              disabled={pending()}
              run={(pin) =>
                run(
                  () => invoke("set_hello", { pin, enabled: !guard()?.hello }),
                  "Windows Hello updated",
                  false,
                )
              }
            />
          </Show>
        </Show>
        <button
          class="guard-row"
          disabled={!props.hasPin || pending()}
          aria-expanded={expanded() === "backup"}
          onClick={() => {
            challenge();
            setExpanded(expanded() === "backup" ? "" : "backup");
          }}
        >
          <KeyRound size={18} />
          <span>
            <b>Check recovery backup</b>
            <small>
              {props.hasPin
                ? "Check three words locally without revealing the phrase"
                : "Set a PIN to check your backup"}
            </small>
          </span>
          <ChevronDown size={15} />
        </button>
        <Show when={expanded() === "backup" && props.hasPin}>
          <div class="guard-detail">
            <div class="guard-words">
              <For each={positions()}>
                {(pos, i) => (
                  <label>
                    Word {pos + 1}
                    <input
                      type="password"
                      autocomplete="off"
                      spellcheck={false}
                      maxLength={32}
                      value={words()[i()] ?? ""}
                      onInput={(e) => {
                        const w = words().slice();
                        w[i()] = e.currentTarget.value;
                        setWords(w);
                        setBackup("");
                      }}
                    />
                  </label>
                )}
              </For>
            </div>
            <PinAction
              label="Check words"
              disabled={pending() || !positions().every((_, i) => words()[i]?.trim())}
              run={async (pin) => {
                const input = words(),
                  g = generation,
                  challenge = positions();
                setWords([]);
                setPending(true);
                setBackup("");
                try {
                  const ok = await invoke<boolean>("check_backup", {
                    positions: challenge,
                    words: input,
                    pin,
                  });
                  if (g === generation && challenge === positions())
                    setBackup(
                      ok
                        ? "The three words match. Keep the full backup safe."
                        : "These words do not match. Check the order and spelling.",
                    );
                } catch {
                  if (g === generation && challenge === positions())
                    setBackup("Could not verify your backup. Check your PIN.");
                } finally {
                  if (g === generation) setPending(false);
                }
              }}
            />
            <p role="status">{backup()}</p>
          </div>
        </Show>
      </Show>
      <Show when={note()}>
        <p role="status">{note()}</p>
      </Show>
    </section>
  );
}
