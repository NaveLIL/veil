import { fireEvent, render, screen } from "@solidjs/testing-library";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "@/App";
import { appStore } from "@/stores/app";
import { visibleIncoming } from "@/lib/visibleReads";

const mocks = vi.hoisted(() => ({
  invoke: vi.fn(),
  attach: vi.fn(),
  handlers: new Map<string, (event: { payload: unknown }) => void>(),
  listen: vi.fn(async (name: string, callback: (event: { payload: unknown }) => void) => {
    mocks.handlers.set(name, callback);
    return () => { mocks.handlers.delete(name); };
  }),
}));

vi.mock("@tauri-apps/api/core", () => ({ invoke: mocks.invoke, Channel: class {} }));
vi.mock("@tauri-apps/api/event", () => ({ listen: mocks.listen }));
vi.mock("@tauri-apps/api/webview", () => ({
  getCurrentWebview: () => ({ setZoom: async () => undefined }),
}));
vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({
    isMaximized: async () => false,
    onResized: async () => () => undefined,
  }),
}));

const WS_URL = "ws://127.0.0.1:9080/v3/events";
const HTTP_URL = "http://127.0.0.1:9080";
const IDENTITY_KEY = "11".repeat(32);
const AUTHENTICATED_SCOPE = {
  userId: "550e8400-e29b-41d4-a716-446655440000",
  canonicalServerOrigin: HTTP_URL,
  bindingGeneration: "1",
};
const CACHED_CHAT = {
  id: "550e8400-e29b-41d4-a716-446655440010",
  name: "Saved project chat",
  type: "dm",
};
const DIRECT = {
  ...CACHED_CHAT,
  serverOrigin: HTTP_URL,
  peerUserId: "550e8400-e29b-41d4-a716-446655440033",
  peerKey: "22".repeat(32),
};
const FILE = {
  id: "1".repeat(32), upload: true, name: "photo.png", count: 1, index: 0,
  conversationId: DIRECT.id, group: false, status: "waiting" as const, percent: 35,
};
const CACHED_MESSAGE = {
  id: "550e8400-e29b-41d4-a716-446655440011",
  conversationId: CACHED_CHAT.id,
  senderKey: IDENTITY_KEY,
  text: "Persisted before the outage",
  isOwn: true,
  pending: false,
  failed: false,
  deliveryUnknown: false,
  timestamp: 100_000,
  createdAt: "1970-01-01T00:01:40Z",
  attachments: [],
};

function mockNativeAccount(
  hasPin: boolean,
  connect: () => Promise<unknown>,
  messages = () => Promise.resolve([CACHED_MESSAGE]),
  directory = (): typeof DIRECT[] => [],
) {
  mocks.invoke.mockImplementation(async (command: string, args?: Record<string, unknown>) => {
    switch (command) {
      case "has_stored_identity":
        return true;
      case "verify_pin":
        return args?.pin === "123456";
      case "has_pin":
        return hasPin;
      case "init_from_seed":
      case "get_identity_key":
        return IDENTITY_KEY;
      case "connect_to_server":
        return connect();
      case "send_attachment_message":
        return mocks.attach(args);
      case "list_cached_conversations":
        return args?.canonicalServerOrigin === HTTP_URL ? [CACHED_CHAT] : [];
      case "get_cached_messages":
        return messages();
      case "get_conversations":
        return directory();
      case "get_messages":
        return messages();
      case "get_conversation_crypto_diagnostics":
      case "list_attachment_transfers":
      case "list_servers":
        return [];
      default:
        return undefined;
    }
  });
}

beforeEach(() => {
  vi.useFakeTimers();
  appStore.setServerEndpoints(WS_URL, HTTP_URL);
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(async () => {
  await appStore.signOut();
  vi.restoreAllMocks();
  vi.clearAllTimers();
  vi.useRealTimers();
});

async function unlockDesktop(pin = "123456") {
  fireEvent.input(screen.getByTestId("lock-pin-input"), { target: { value: pin } });
  fireEvent.click(screen.getByRole("button", { name: "Unlock" }));
  await vi.advanceTimersByTimeAsync(610);
}

describe("desktop saved history on cold startup", () => {
  it.each([false, true])("opens locally saved messages with PIN configured = %s", async (hasPin) => {
    mockNativeAccount(hasPin, vi.fn().mockRejectedValue(new Error("Node unavailable")));
    render(() => <App />);
    await vi.advanceTimersByTimeAsync(0);

    if (hasPin) {
      expect(screen.getByTestId("lock-pin-input")).toBeInTheDocument();
      expect(mocks.invoke).not.toHaveBeenCalledWith("list_cached_conversations", expect.anything());
      await unlockDesktop("654321");
      expect(screen.getByText("Incorrect PIN")).toBeInTheDocument();
      expect(mocks.invoke).not.toHaveBeenCalledWith("list_cached_conversations", expect.anything());
      await vi.advanceTimersByTimeAsync(200);
      await unlockDesktop();
    }

    fireEvent.click(screen.getByRole("button", { name: `Open ${CACHED_CHAT.name}` }));
    await vi.advanceTimersByTimeAsync(0);
    expect(screen.getByText(CACHED_MESSAGE.text)).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: `Message ${CACHED_CHAT.name}` })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Sending blocked while offline" })).toBeDisabled();
    expect(mocks.invoke).toHaveBeenCalledWith("get_cached_messages", {
      canonicalServerOrigin: HTTP_URL,
      conversationId: CACHED_CHAT.id,
      beforeMessageId: null,
    });
    expect(appStore.authenticatedServerScope()).toBeNull();

    if (hasPin) {
      fireEvent.click(screen.getByRole("button", { name: "Lock Veil" }));
      expect(screen.queryByText(CACHED_MESSAGE.text)).toBeNull();
    } else {
      appStore.setServerEndpoints("wss://other.example.test/v3/events", "https://other.example.test");
      expect(screen.queryByText(CACHED_MESSAGE.text)).toBeNull();
      await vi.advanceTimersByTimeAsync(0);
      expect(screen.getByText("No saved Directs or Rooms")).toBeInTheDocument();
    }
  });

  it("drops a cached read that completes after lock", async () => {
    let resolveRead!: (rows: typeof CACHED_MESSAGE[]) => void;
    const read = new Promise<typeof CACHED_MESSAGE[]>((resolve) => { resolveRead = resolve; });
    mockNativeAccount(true, vi.fn().mockRejectedValue(new Error("Node unavailable")), () => read);
    render(() => <App />);
    await vi.advanceTimersByTimeAsync(0);
    await unlockDesktop();
    fireEvent.click(screen.getByRole("button", { name: `Open ${CACHED_CHAT.name}` }));
    expect(mocks.invoke).toHaveBeenCalledWith("get_cached_messages", expect.anything());
    fireEvent.click(screen.getByRole("button", { name: "Lock Veil" }));
    resolveRead([CACHED_MESSAGE]);
    await vi.advanceTimersByTimeAsync(0);
    expect(screen.getByTestId("lock-pin-input")).toBeInTheDocument();
    expect(screen.queryByText(CACHED_MESSAGE.text)).toBeNull();
  });
});

describe("desktop connection recovery", () => {
  it("never counts messages obscured by the floating composer as visible", () => {
    const list = document.createElement("div");
    const island = document.createElement("div");
    list.getBoundingClientRect = () => new DOMRect(0, 20, 600, 480);
    island.getBoundingClientRect = () => new DOMRect(15, 410, 570, 75);
    for (const top of [-10, 25, 365, 395, 430]) {
      const element = document.createElement("div");
      element.dataset.incomingId = String(top);
      element.getBoundingClientRect = () => new DOMRect(10, top, 500, 30);
      list.append(element);
    }
    expect(visibleIncoming(list, island)).toEqual(["25", "365"]);
    const jump = document.createElement("button");
    jump.className = "veil-timeline-jump";
    jump.getBoundingClientRect = () => new DOMRect(440, 361, 130, 34);
    document.createElement("div").append(list, island, jump);
    expect(visibleIncoming(list, island)).toEqual(["25"]);
  });

  it("keeps a scrolled chat in place until the reader jumps to the new message", async () => {
    mockNativeAccount(false, vi.fn().mockResolvedValue(AUTHENTICATED_SCOPE), undefined, () => [DIRECT]);
    const view = render(() => <App />);
    await vi.advanceTimersByTimeAsync(0);
    fireEvent.click(screen.getByRole("button", { name: `Open ${DIRECT.name}` }));
    await vi.advanceTimersByTimeAsync(0);
    const list = view.container.querySelector<HTMLDivElement>(".veil-timeline-scroll")!;
    Object.defineProperties(list, { clientHeight: { value: 400 }, scrollHeight: { value: 1200 } });
    list.scrollTo = vi.fn();
    list.scrollTop = 250;
    fireEvent.scroll(list);
    expect(screen.getByRole("button", { name: "Jump to latest" })).toBeInTheDocument();
    appStore.addMessage({
      id: "550e8400-e29b-41d4-a716-446655440099", conversationId: DIRECT.id,
      senderName: DIRECT.name, senderKey: DIRECT.peerKey, text: "new arrival", isOwn: false, timestamp: 200_000,
    });
    await vi.advanceTimersByTimeAsync(30);
    expect(list.scrollTop).toBe(250);
    expect(list.scrollTo).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Show new messages" }));
    expect(list.scrollTo).toHaveBeenCalledWith(expect.objectContaining({ top: 1200 }));
    list.scrollTop = 800;
    fireEvent.scroll(list);
    expect(screen.queryByText("New messages")).toBeNull();
  });

  it("keeps drafts bound to their recipient and ignores a stale native read", async () => {
    const other = { ...DIRECT, name: "Other recipient", id: "550e8400-e29b-41d4-a716-446655440055" };
    mockNativeAccount(false, vi.fn().mockResolvedValue(AUTHENTICATED_SCOPE), async () => [], () => [DIRECT, other]);
    const fallback = mocks.invoke.getMockImplementation()!;
    let release!: (draft: { text: string }) => void;
    const late = new Promise<{ text: string }>(resolve => { release = resolve; });
    mocks.invoke.mockImplementation(async (cmd, args) => {
      if (cmd === "load_composer_draft") return args.conversationId === DIRECT.id ? late : { text: "restored draft" };
      return fallback(cmd, args);
    });
    render(() => <App />);
    await vi.advanceTimersByTimeAsync(0);
    fireEvent.click(screen.getByRole("button", { name: `Open ${DIRECT.name}` }));
    await vi.advanceTimersByTimeAsync(0);
    const editor = screen.getByRole("textbox", { name: `Message ${DIRECT.name}` });
    fireEvent.input(editor, { target: { value: "do not move" } });
    expect(mocks.invoke).toHaveBeenCalledWith("save_composer_draft", expect.objectContaining({
      conversationId: DIRECT.id, text: "do not move", replyToId: null,
    }));
    fireEvent.click(screen.getByRole("button", { name: `Open ${other.name}` }));
    release({ text: "stale" });
    await vi.advanceTimersByTimeAsync(0);
    expect(screen.getByRole("textbox", { name: `Message ${other.name}` })).toHaveValue("restored draft");
  });

  it("applies receipts in place, ignoring old scopes, late delivery and stale history", async () => {
    mockNativeAccount(false, vi.fn().mockResolvedValue(AUTHENTICATED_SCOPE),
      async () => [{ ...CACHED_MESSAGE, delivery: "sent" }], () => [DIRECT]);
    render(() => <App />);
    await appStore.setupEventListeners();
    await vi.advanceTimersByTimeAsync(0);
    fireEvent.click(screen.getByRole("button", { name: `Open ${DIRECT.name}` }));
    await vi.advanceTimersByTimeAsync(0);
    const receipt = (delivery: string, generation = "1") => mocks.handlers.get("veil://direct-receipt")!({
      payload: { delivery, ids: [CACHED_MESSAGE.id], conversationId: DIRECT.id,
        serverScopeOrigin: HTTP_URL, serverBindingGeneration: generation },
    });
    receipt("read", "7");
    expect(screen.getByText("Sent")).toBeInTheDocument();
    receipt("delivered");
    expect(screen.getByText("Delivered")).toBeInTheDocument();
    const staleHistory = appStore.loadMessages(DIRECT.id);
    receipt("read");
    receipt("delivered");
    await staleHistory;
    expect(screen.getByText("Read")).toBeInTheDocument();
  });

  it("persists edits during reconnect with the last confirmed local draft scope", async () => {
    const connect = vi.fn().mockResolvedValueOnce(AUTHENTICATED_SCOPE)
      .mockRejectedValueOnce(new Error("offline"));
    mockNativeAccount(false, connect, undefined, () => [DIRECT]);
    render(() => <App />);
    await vi.advanceTimersByTimeAsync(0);
    fireEvent.click(screen.getByRole("button", { name: `Open ${DIRECT.name}` }));
    await vi.advanceTimersByTimeAsync(0);
    await appStore.connectToServer(true).catch(() => {});
    expect(appStore.connected()).toBe(false);
    fireEvent.input(screen.getByRole("textbox", { name: `Message ${DIRECT.name}` }),
      { target: { value: "draft offline" } });
    expect(mocks.invoke).toHaveBeenCalledWith("save_composer_draft", expect.objectContaining({
      conversationId: DIRECT.id, text: "draft offline", expectedBinding: expect.objectContaining({
        expectedBindingGeneration: AUTHENTICATED_SCOPE.bindingGeneration,
      }),
    }));
  });

  it("restores active transfers once, respects a manual pause and never replays uncertain delivery", async () => {
    mockNativeAccount(false, vi.fn().mockResolvedValue(AUTHENTICATED_SCOPE), undefined, () => [DIRECT]);
    const paused = { ...FILE, id: "2".repeat(32), name: "paused.bin", upload: false, status: "paused" as const };
    const uncertain = { ...FILE, id: "3".repeat(32), name: "sent.txt", status: "publishing" as const };
    vi.spyOn(appStore, "listAttachmentTransfers").mockResolvedValue([FILE, paused, uncertain]);
    const resume = vi.spyOn(appStore, "resumeAttachmentTransfer").mockImplementation(() => new Promise(() => {}));
    render(() => <App />);
    await vi.advanceTimersByTimeAsync(0);
    expect(resume).toHaveBeenCalledTimes(1);
    expect(resume).toHaveBeenCalledWith(FILE, true, expect.anything());
    expect(screen.getByText("Check delivery in chat")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Resume sent.txt" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Resume paused.bin" }));
    expect(resume).toHaveBeenCalledWith(paused, false, expect.anything());
    fireEvent.click(screen.getByRole("button", { name: "Pause photo.png" }));
    expect(mocks.invoke).toHaveBeenCalledWith("control_attachment_transfer", {
      id: FILE.id, action: "pause", expectedUserId: AUTHENTICATED_SCOPE.userId, expectedServerOrigin: HTTP_URL,
    });
    fireEvent.click(screen.getByRole("button", { name: "Cancel paused.bin" }));
    expect(mocks.invoke).toHaveBeenCalledWith("control_attachment_transfer", expect.objectContaining({
      id: paused.id, action: "cancel",
    }));
    appStore.setServerEndpoints("wss://other.example.test/v3/events", "https://other.example.test");
    resume.mock.calls[0][2].onmessage({ entry: FILE, stage: "Uploading", percent: 75 });
    expect(screen.queryByLabelText("File transfers")).toBeNull();
  });

  it("keeps a single upload and its progress through a confirmed Direct reconnect", async () => {
    const connect = vi.fn().mockResolvedValueOnce(AUTHENTICATED_SCOPE)
      .mockResolvedValueOnce({ ...AUTHENTICATED_SCOPE, bindingGeneration: "2" });
    mockNativeAccount(false, connect, undefined, () => [DIRECT]);
    let finish!: (sequence: number) => void;
    mocks.attach.mockReturnValueOnce(new Promise<number>((resolve) => { finish = resolve; }));
    render(() => <App />);
    await vi.advanceTimersByTimeAsync(0);
    fireEvent.click(screen.getByRole("button", { name: `Open ${DIRECT.name}` }));
    await vi.advanceTimersByTimeAsync(0);
    const composer = () => screen.getByRole("textbox", { name: `Message ${DIRECT.name}` });
    fireEvent.input(composer(), { target: { value: "caption" } });
    const attach = () => screen.getByRole("button", { name: "Attach encrypted files" });
    fireEvent.click(attach());
    const { progress } = mocks.attach.mock.calls[0][0];
    progress.onmessage({ stage: "Uploading", percent: 9, entry: { ...FILE, percent: 0 } });
    const bar = () => screen.getByRole("progressbar", { name: "File upload" });
    expect(bar()).toHaveAttribute("value", "9");
    progress.onmessage({ stage: "Verifying", percent: 2 });
    expect(bar()).toHaveAttribute("value", "9");
    expect(screen.getByText("Verifying")).toBeInTheDocument();
    progress.onmessage({ stage: "Reconnecting", percent: 9 });
    await appStore.connectToServer(true);
    await vi.advanceTimersByTimeAsync(0);
    expect(attach()).toBeDisabled();
    expect(screen.getByText("Upload · Reconnecting…")).toBeInTheDocument();
    progress.onmessage({ stage: "Uploading", percent: 65 });
    expect(bar()).toHaveAttribute("value", "65");
    finish(1);
    await vi.advanceTimersByTimeAsync(0);
    expect(attach()).toBeEnabled();
    expect(composer()).toHaveValue("");
    progress.onmessage({ stage: "Uploading", percent: 100 });
    expect(screen.queryByRole("progressbar")).toBeNull();
    expect(mocks.attach).toHaveBeenCalledTimes(1);
  });

  it.each(["", "a newer draft"])("clears only the committed draft after a late outbox receipt, keeping %j", async (edit) => {
    const connect = vi.fn().mockResolvedValueOnce(AUTHENTICATED_SCOPE)
      .mockResolvedValueOnce({ ...AUTHENTICATED_SCOPE, bindingGeneration: "2" });
    mockNativeAccount(false, connect, undefined, () => [DIRECT]);
    let accept!: () => void;
    vi.spyOn(appStore, "sendMessage").mockImplementationOnce(() => new Promise((resolve) => {
      accept = () => resolve({
        kind: "durable_direct",
        localMessageId: CACHED_MESSAGE.id,
        clientMessageId: CACHED_MESSAGE.id,
        transportEnqueued: false,
      });
    }));
    render(() => <App />);
    await vi.advanceTimersByTimeAsync(0);
    fireEvent.click(screen.getByRole("button", { name: `Open ${DIRECT.name}` }));
    await vi.advanceTimersByTimeAsync(0);
    const composer = () => screen.getByRole("textbox", { name: `Message ${DIRECT.name}` });
    fireEvent.input(composer(), { target: { value: "committed before disconnect" } });
    fireEvent.keyDown(composer(), { key: "Enter" });
    await appStore.connectToServer(true);
    await vi.advanceTimersByTimeAsync(0);
    expect(composer()).toHaveValue("committed before disconnect");
    if (edit) fireEvent.input(composer(), { target: { value: edit } });
    accept();
    await vi.advanceTimersByTimeAsync(0);
    expect(composer()).toHaveValue(edit);
    expect(appStore.sendMessage).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["same peer", DIRECT, true],
    ["different peer key", { ...DIRECT, peerKey: "33".repeat(32) }, false],
    ["different peer account", { ...DIRECT, peerUserId: AUTHENTICATED_SCOPE.userId }, false],
    ["different origin", { ...DIRECT, serverOrigin: "https://other.example:443" }, false],
    ["missing Direct", null, false],
  ] as const)("rechecks the selected Direct after reconnect with %s", async (_, next, resume) => {
    let rows = [DIRECT];
    const connect = vi.fn().mockResolvedValueOnce(AUTHENTICATED_SCOPE)
      .mockResolvedValueOnce({ ...AUTHENTICATED_SCOPE, bindingGeneration: "2" });
    mockNativeAccount(false, connect, undefined, () => rows);
    render(() => <App />);
    await vi.advanceTimersByTimeAsync(0);
    fireEvent.click(screen.getByRole("button", { name: `Open ${DIRECT.name}` }));
    await vi.advanceTimersByTimeAsync(0);
    const composer = screen.getByRole("textbox", { name: `Message ${DIRECT.name}` });
    fireEvent.input(composer, { target: { value: "draft before disconnect" } });
    rows = next ? [next] : [];
    await appStore.connectToServer(true);
    await vi.advanceTimersByTimeAsync(0);
    expect(appStore.activeConversationId()).toBe(resume ? DIRECT.id : null);
    expect(appStore.workspaceRoute().scope?.bindingGeneration).toBe("2");
    if (resume) {
      expect(screen.getByRole("textbox", { name: `Message ${DIRECT.name}` })).toHaveValue("draft before disconnect");
    } else {
      expect(screen.queryByDisplayValue("draft before disconnect")).toBeNull();
    }
  });

  it.each(["same", "revoked", "replaced", "removed"] as const)(
    "revalidates a Space and its Room on reconnect with %s access", async (outcome) => {
      const id = "550e8400-e29b-41d4-a716-446655440004";
      const room = { id: "room", name: "workshop", server_id: id, conversation_id: DIRECT.id, channel_type: 0 };
      let changed = false;
      const connect = vi.fn().mockResolvedValueOnce(AUTHENTICATED_SCOPE)
        .mockResolvedValueOnce({ ...AUTHENTICATED_SCOPE, bindingGeneration: "2" });
      mockNativeAccount(false, connect, async () => []);
      const native = mocks.invoke.getMockImplementation()!;
      mocks.invoke.mockImplementation(async (command, args) => {
        switch (command) {
          case "list_servers": return changed && outcome === "removed" ? [] :
            [{ id, owner_id: DIRECT.peerUserId, name: "QA Space" }];
          case "list_channels": return changed && outcome === "revoked" ? [] :
            [changed && outcome === "replaced" ? { ...room, conversation_id: "other" } : room];
          case "list_server_members": return [{
            user_id: AUTHENTICATED_SCOPE.userId, username: "member", role_ids: changed ? [] : ["mod"],
          }];
          case "list_roles": return [
            { id: "default", server_id: id, name: "everyone", permissions: 3, is_default: true },
            { id: "mod", server_id: id, name: "mod", position: 1, permissions: 16 },
          ];
          default: return native(command, args);
        }
      });
      render(() => <App />);
      await vi.advanceTimersByTimeAsync(0);
      await appStore.loadServers();
      appStore.selectServer(id);
      await vi.advanceTimersByTimeAsync(0);
      expect(appStore.activeChannelId()).toBe(room.id);
      expect(appStore.serverMembers()[id][0].serverId).toBe(id);
      if (outcome === "same") {
        appStore.openServerSettings(id);
        appStore.setServerSettingsSection("roles");
        await vi.advanceTimersByTimeAsync(0);
      }
      changed = true;
      await appStore.connectToServer(true);
      await vi.advanceTimersByTimeAsync(0);
      expect(appStore.activeChannelId()).toBe(outcome === "same" ? room.id : null);
      expect(appStore.activeServerId()).toBe(outcome === "removed" ? null : id);
      expect(appStore.serverMembers()[id]?.[0]?.roleIds ?? []).toEqual([]);
      if (outcome === "same") {
        expect(appStore.screen()).toBe("serverSettings");
        expect(appStore.serverSettingsSection()).toBe("roles");
      }
    });

  it("shows the outage at startup, coalesces retries and recovers on the same Node", async () => {
    let rejectRetry!: (error: Error) => void;
    const retry = new Promise<never>((_, reject) => { rejectRetry = reject; });
    const connect = vi.fn<() => Promise<unknown>>()
      .mockRejectedValueOnce(new Error("Node unavailable"))
      .mockReturnValueOnce(retry)
      .mockResolvedValueOnce(AUTHENTICATED_SCOPE);
    mockNativeAccount(false, connect);

    render(() => <App />);
    await vi.advanceTimersByTimeAsync(0);
    const retryButton = screen.getByRole("button", { name: "Retry now" });
    expect(screen.getByRole("status")).toHaveTextContent("Veil will retry automatically");
    expect(screen.getByText("Offline")).toBeInTheDocument();
    expect(appStore.identity()).toBe(IDENTITY_KEY);
    expect(connect).toHaveBeenCalledTimes(1);

    fireEvent.click(retryButton);
    fireEvent.click(retryButton);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(retryButton).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByRole("status")).toHaveTextContent("Connecting to your Node");
    expect(connect).toHaveBeenCalledTimes(2);

    rejectRetry(new Error("Node still unavailable"));
    await vi.advanceTimersByTimeAsync(1_999);
    expect(retryButton).toHaveAttribute("aria-disabled", "false");
    expect(connect).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(connect).toHaveBeenCalledTimes(3);
    expect(screen.queryByRole("button", { name: "Retry now" })).toBeNull();
    expect(screen.getByText("Online")).toBeInTheDocument();
    expect(appStore.authenticatedServerScope()).toEqual(AUTHENTICATED_SCOPE);
    expect(mocks.invoke.mock.calls.filter(([command]) => command === "connect_to_server"))
      .toEqual(Array(3).fill(["connect_to_server", { serverUrl: WS_URL, serverHttpUrl: HTTP_URL }]));
  });

  it("unlocks offline and keeps queued or late connection work out of a locked session", async () => {
    let rejectPending!: (error: Error) => void;
    const pending = new Promise<never>((_, reject) => { rejectPending = reject; });
    const connect = vi.fn<() => Promise<unknown>>()
      .mockRejectedValueOnce(new Error("Node unavailable"))
      .mockReturnValueOnce(pending);
    mockNativeAccount(true, connect);

    render(() => <App />);
    await vi.advanceTimersByTimeAsync(0);
    expect(connect).not.toHaveBeenCalled();

    const lock = () => fireEvent.click(screen.getByRole("button", { name: "Lock Veil" }));

    await unlockDesktop();
    expect(screen.getByText("Offline")).toBeInTheDocument();
    expect(connect).toHaveBeenCalledTimes(1);
    lock();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(connect).toHaveBeenCalledTimes(1);

    await unlockDesktop();
    expect(screen.getByRole("status")).toHaveTextContent("Connecting to your Node");
    expect(connect).toHaveBeenCalledTimes(2);
    lock();
    rejectPending(new Error("Connection failed after locking"));
    await vi.advanceTimersByTimeAsync(30_000);

    expect(screen.getByTestId("lock-pin-input")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry now" })).toBeNull();
    expect(connect).toHaveBeenCalledTimes(2);
    expect(appStore.identity()).toBeNull();
    expect(appStore.reconnecting()).toBe(false);
    expect(appStore.authenticatedServerScope()).toBeNull();
  });
});
