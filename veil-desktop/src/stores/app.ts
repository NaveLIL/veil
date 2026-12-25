import { batch, createSignal } from "solid-js";
import { invoke, type Channel as IpcChannel } from "@tauri-apps/api/core";
import { validatedMessageSendAcceptance } from "@/lib/messageSendAcceptance";
import { decisionDialog } from "@/lib/decisionDialog";
import { listen, type EventCallback, type UnlistenFn } from "@tauri-apps/api/event";
import {
  storedMessageTimestamp,
  validatedDirectReceipt,
  validatedLiveMessage,
  validatedSearchResultContext,
  validatedStoredMessages,
  type MessageAuthorContextWire,
  type SearchResultContextDto,
  type StoredMessageDto,
} from "@/lib/identityIpcBoundary";

// ─── Types ───────────────────────────────────────────

export type Screen = "onboarding" | "locked" | "disclaimer" | "chat" | "settings" | "serverSettings";

export interface DirectPreferences {
  pinned: boolean;
  blocked: boolean;
  mode: "all" | "replies" | "muted";
}

export interface Conversation {
  direct?: DirectPreferences;
  id: string;
  type: "dm" | "group" | "channel";
  circleAvatar?: number;
  name: string;
  serverOrigin?: string;
  peerUserId?: string;
  peerKey?: string;
  lastMessage?: string;
  lastMessageTime?: number;
  unreadCount: number;
  online?: boolean;
}

export interface GroupMember {
  userId: string;
  identityKey: string;
  username: string;
  role: number; // 0=member, 1=admin, 2=owner
  joinedAt: string;
}

export interface Server {
  id: string;
  name: string;
  description?: string;
  ownerId: string;
}

export interface Channel {
  id: string;
  serverId: string;
  conversationId?: string;
  name: string;
  channelType: number; // 0=text, 1=voice, 2=category
  categoryId?: string;
  position: number;
  topic?: string;
  nsfw: boolean;
  slowmodeSecs: number;
}

export interface Role {
  id: string;
  serverId: string;
  name: string;
  permissions: number;
  position: number;
  color?: number;
  isDefault: boolean;
  hoist: boolean;
  mentionable: boolean;
}

export interface ServerMember {
  serverId: string;
  userId: string;
  identityKey?: string;
  username: string;
  nickname?: string;
  roleIds: string[];
  joinedAt: string;
}

export interface Message {
  id: string;
  conversationId: string;
  senderName: string;
  senderUserId?: string;
  senderKey: string;
  senderSigningKey?: string;
  senderProfileVersion?: string;
  senderProfileOrigin?: string;
  senderOrigin?: string;
  senderAuthorContext?: MessageAuthorContextWire;
  text: string;
  timestamp: number;
  isOwn: boolean;
  pending?: boolean;
  queuedDirect?: boolean;
  failed?: boolean;
  deliveryUnknown?: boolean;
  delivery?: "sent" | "delivered" | "read";
  replyToId?: string;
  attachments?: MessageAttachment[];
}

export interface TransferEntry {
  id: string;
  name: string;
  upload: boolean;
  conversationId: string | null;
  group: boolean;
  count: number;
  index: number;
  percent: number;
  status: "waiting" | "running" | "paused" | "failed" | "publishing" | "confirm" | "stopping";
}

export interface AttachmentProgress {
  entry?: TransferEntry;
  stage: "Queued" | "Paused" | "Preparing" | "Verifying" | "Uploading" | "Downloading" | "Reconnecting";
  percent: number;
  attempt?: number;
}

export interface MessageAttachment {
  ordinal: number;
  mediaId: string;
  fileName: string;
  detectedMime: string;
  plaintextSize: number;
}

export interface PushSubscription {
  id: string;
  endpointHint: string;
  deviceLabel?: string;
  kind: "unifiedpush";
  createdAt: string;
  lastUsed?: string;
  enabled: boolean;
  mutedUntil?: string;
  validated: boolean;
}

export interface ServerBan {
  userId: string;
  username: string;
  bannedBy: string;
  reason?: string;
  createdAt: string;
}

export interface RoomAccessRule {
  targetId: string;
  targetType: 0 | 1;
  allow: number;
  deny: number;
}

export interface VeilLinkRecord {
  id: string;
  public_selector: string;
  version: 1;
  type: "space";
  space_id: string;
  max_uses: number;
  uses: number;
  expires_at: string;
  revoked_at?: string;
  created_at: string;
}

export interface CreatedVeilLink extends VeilLinkRecord {
  share_url: string;
}

export interface PendingVeilLink {
  flowId: string;
  canonicalOrigin: string;
  selectorRef: string;
  expiresInSeconds: number;
}

export interface PendingNodeAccessPass {
  flowId: string;
  canonicalOrigin: string;
  tokenRef: string;
  expiresInSeconds: number;
}

export interface ConversationCryptoDiagnostic {
  conversationId: string;
  code: string;
  detail: string;
}

export type WorkspaceRouteScope = {
  canonicalServerOrigin: string;
  bindingGeneration: string;
};

export type WorkspaceRoute =
  | { kind: "home"; view: "overview" | "friends" | "requests"; scope: WorkspaceRouteScope | null }
  | { kind: "direct"; directId: string; scope: WorkspaceRouteScope }
  | { kind: "circle"; circleId: string; scope: WorkspaceRouteScope }
  | { kind: "space"; spaceId: string; roomId?: string; scope: WorkspaceRouteScope };

// ─── Global App State ────────────────────────────────

const [screen, setScreenRaw] = createSignal<Screen>("onboarding");
const [identity, setIdentity] = createSignal<string | null>(null);
const [userId, setUserId] = createSignal<string | null>(null);
const [conversations, setConversations] = createSignal<Conversation[]>([]);
// A Room is never a Direct. Only a currently authorized channel directory
// can map these local counts to a visible entry.
const [roomUnread, setRoomUnread] = createSignal<Record<string, number>>({});
const [roomAttention, setRoomAttention] = createSignal<Record<string, boolean>>({});
const [pinRevision, setPinRevision] = createSignal(0);
export const DIRECT_PIN = "veil.direct.pin.v1";
const [circleRosterRevision, setCircleRosterRevision] = createSignal(0);
const [circleReadRevision, setCircleReadRevision] = createSignal(0);
export const CIRCLE_PIN = "veil.circle.pin.v1";
export const ROOM_PIN = "veil.pin.v1";
let lastRoomToast = 0;
let unreadRevision = 0;
let locatingUnread: number | undefined;

// A cold start only knows conversation ids. Resolve badges through authorized
// Room lists, in sequence, stopping once the unread Rooms have been located.
async function locateUnreadRooms() {
  const epoch = captureUiSessionEpoch();
  if (locatingUnread === epoch || !authenticatedServerScope() || !servers().length) return;
  const missing = new Set(Object.keys(roomUnread()).filter(id => roomUnread()[id] > 0));
  if (!missing.size) return;
  const accountFor = (rows: Channel[]) => {
    for (const row of rows) if (row.conversationId) missing.delete(row.conversationId);
  };
  for (const rows of Object.values(channelsByServer())) accountFor(rows);
  locatingUnread = epoch;
  try {
    for (const server of servers()) {
      if (!missing.size || !isUiSessionEpochCurrent(epoch)) break;
      if (channelsByServer()[server.id] || activeServerId() === server.id) continue;
      if (await appStore.loadChannels(server.id, false, true)) accountFor(channelsByServer()[server.id] ?? []);
    }
  } finally {
    if (locatingUnread === epoch) locatingUnread = undefined;
  }
}
const [workspaceRoute, setWorkspaceRouteRaw] = createSignal<WorkspaceRoute>({
  kind: "home",
  view: "overview",
  scope: null,
});
const [messages, setMessages] = createSignal<Message[]>([]);
const [isSidebarCollapsed, setSidebarCollapsed] = createSignal(false);
const [connected, setConnected] = createSignal(false);
const [reconnecting, setReconnecting] = createSignal(false);

const DEFAULT_SERVER_ENDPOINTS = {
  // A packaged client must never silently target an unrelated public service.
  // Production builds provide VITE_VEIL_{WS,HTTP}_URL explicitly; the safe
  // fallback is the loopback gateway used by the local Compose setup.
  ws: "ws://127.0.0.1:9080/v3/events",
  http: "http://127.0.0.1:9080",
} as const;
const SERVER_ENDPOINTS_STORAGE_KEY = "veil.server-endpoints.v1";

type ServerEndpoints = { ws: string; http: string };

export interface AuthenticatedServerScope {
  userId: string;
  canonicalServerOrigin: string;
  bindingGeneration: string;
}

export interface NetworkProfileView {
  canonicalServerOrigin: string;
  userId: string;
  identityKey: string;
  username: string;
  displayName: string | null;
  about: string;
  avatarAssetId: string | null;
  avatarJpegBase64: string | null;
  profileVersion: string;
  profileUpdatedAt: string;
  observedAt: string;
  proofState: "not_compared" | "verified_on_this_device" | "identity_changed" | "current_account";
}

export interface IdentityVerificationView {
  canonicalServerOrigin: string;
  userId: string;
  identityKey: string;
  signingKey: string;
  fingerprintVersion: "account_v2";
  fingerprintHex: string;
  fingerprintEmoji: string;
  proofState: "not_compared" | "verified_on_this_device" | "identity_changed";
}

export interface CachedIdentityProofView {
  canonicalServerOrigin: string;
  userId: string;
  identityKey: string;
  proofState: "not_compared" | "verified_on_this_device" | "identity_changed";
}

export interface ProfileUpdateNotice {
  canonicalServerOrigin: string;
  userId: string;
  profileVersion: string;
}

export interface IdentityChangeNotice {
  canonicalServerOrigin: string;
  userId: string;
}

export interface ServerEndpointChange {
  originChanged: boolean;
  transportChanged: boolean;
}

export function canonicalServerOriginFromHttpUrl(httpRaw: string): string {
  const url = new URL(httpRaw);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("Server origin must use http or https");
  }
  const bareHost = url.hostname.replace(/^\[/, "").replace(/\]$/, "").toLowerCase();
  const authority = bareHost.includes(":") ? `[${bareHost}]` : bareHost;
  const port = url.port || (url.protocol === "https:" ? "443" : "80");
  return `${url.protocol}//${authority}:${port}`;
}

function pendingVeilLinkFromJSON(value: unknown): PendingVeilLink | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const candidate = value as Partial<PendingVeilLink>;
  if (
    typeof candidate.flowId !== "string"
    || !/^[0-9a-f]{64}$/.test(candidate.flowId)
    || typeof candidate.canonicalOrigin !== "string"
    || typeof candidate.selectorRef !== "string"
    || !/^[0-9a-f]{12}$/.test(candidate.selectorRef)
    || typeof candidate.expiresInSeconds !== "number"
    || !Number.isSafeInteger(candidate.expiresInSeconds)
    || candidate.expiresInSeconds < 0
    || candidate.expiresInSeconds > 5 * 60
  ) return null;
  try {
    const parsed = new URL(candidate.canonicalOrigin);
    const bareHost = parsed.hostname.replace(/^\[/, "").replace(/\]$/, "").toLowerCase();
    const loopback = bareHost === "localhost"
      || bareHost === "127.0.0.1"
      || bareHost === "::1";
    if (
      parsed.pathname !== "/"
      || parsed.search
      || parsed.hash
      || parsed.username
      || parsed.password
      || (parsed.protocol === "http:" && !loopback)
      || canonicalServerOriginFromHttpUrl(candidate.canonicalOrigin) !== candidate.canonicalOrigin
    ) return null;
  } catch {
    return null;
  }
  return candidate as PendingVeilLink;
}

export function pendingNodeAccessPassFromJSON(value: unknown): PendingNodeAccessPass | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const keys = Object.keys(value).sort();
  if (keys.join("\n") !== [
    "canonicalOrigin",
    "expiresInSeconds",
    "flowId",
    "tokenRef",
  ].join("\n")) return null;
  const candidate = value as Partial<PendingNodeAccessPass>;
  if (
    typeof candidate.flowId !== "string"
    || !/^[0-9a-f]{64}$/.test(candidate.flowId)
    || typeof candidate.canonicalOrigin !== "string"
    || typeof candidate.tokenRef !== "string"
    || !/^[0-9a-f]{12}$/.test(candidate.tokenRef)
    || typeof candidate.expiresInSeconds !== "number"
    || !Number.isSafeInteger(candidate.expiresInSeconds)
    || candidate.expiresInSeconds < 0
    || candidate.expiresInSeconds > 10 * 60
  ) return null;
  try {
    const parsed = new URL(candidate.canonicalOrigin);
    if (
      parsed.protocol !== "https:"
      || parsed.pathname !== "/"
      || parsed.search
      || parsed.hash
      || parsed.username
      || parsed.password
      || canonicalServerOriginFromHttpUrl(candidate.canonicalOrigin) !== candidate.canonicalOrigin
    ) return null;
  } catch {
    return null;
  }
  return candidate as PendingNodeAccessPass;
}

export function nodeAccessEndpointsFromOrigin(canonicalOrigin: string): ServerEndpoints {
  if (canonicalServerOriginFromHttpUrl(canonicalOrigin) !== canonicalOrigin) {
    throw new Error("Node Access Pass origin is not canonical");
  }
  const http = new URL(canonicalOrigin);
  if (http.protocol !== "https:" || http.pathname !== "/" || http.search || http.hash) {
    throw new Error("Node Access Pass origin must use HTTPS");
  }
  const ws = new URL(http.toString());
  ws.protocol = "wss:";
  ws.pathname = "/v3/events";
  return {
    ws: ws.toString(),
    http: http.toString().replace(/\/$/, ""),
  };
}

export function friendlyNodeAccessError(error: unknown): string {
  const detail = String(error);
  if (detail.includes("node access registration is closed")) {
    return "Registration on this Veil Node is invite-only. Paste a Node Access Pass from the node administrator, then continue with this identity.";
  }
  if (detail.includes("node access pass is invalid, expired, or already used")) {
    return "This Node Access Pass is invalid, expired, or has already been used. Ask the node administrator for a fresh one-time pass.";
  }
  if (detail.includes("Node Access Pass") || detail.includes("node access pass")) {
    return detail;
  }
  return detail;
}

function normalizeServerEndpoints(wsRaw: string, httpRaw: string): ServerEndpoints | null {
  try {
    const ws = new URL(wsRaw.trim());
    const http = new URL(httpRaw.trim());
    const loopback = (hostname: string) =>
      hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";

    const securePair = ws.protocol === "wss:" && http.protocol === "https:";
    const localPair = ws.protocol === "ws:" && http.protocol === "http:" &&
      loopback(ws.hostname) && loopback(http.hostname);
    if ((!securePair && !localPair) || ws.host !== http.host) return null;
    if (ws.username || ws.password || ws.search || ws.hash) return null;
    if (http.username || http.password || http.search || http.hash) return null;
    if (http.pathname !== "/") return null;
    // One-way local configuration migration. An exact historical /ws value
    // is credential-free and origin-equivalent, so rewrite only its path;
    // arbitrary aliases remain rejected.
    if (ws.pathname === "/ws") ws.pathname = "/v3/events";
    if (ws.pathname !== "/v3/events") return null;

    return {
      ws: ws.toString(),
      http: http.toString().replace(/\/$/, ""),
    };
  } catch {
    return null;
  }
}

function initialServerEndpoints(): ServerEndpoints {
  try {
    const stored = JSON.parse(localStorage.getItem(SERVER_ENDPOINTS_STORAGE_KEY) || "null") as
      | Partial<ServerEndpoints>
      | null;
    if (stored && typeof stored.ws === "string" && typeof stored.http === "string") {
      const normalized = normalizeServerEndpoints(stored.ws, stored.http);
      if (normalized) return normalized;
    }
  } catch {
    // Treat malformed or unavailable renderer storage as untrusted input.
  }

  // Packaged endpoints are the first-run default, not a policy lock. A valid
  // explicit self-host choice must survive application restarts.
  const configured = normalizeServerEndpoints(
    import.meta.env.VITE_VEIL_WS_URL || "",
    import.meta.env.VITE_VEIL_HTTP_URL || "",
  );
  if (configured) return configured;

  return { ...DEFAULT_SERVER_ENDPOINTS };
}

const initialEndpoints = initialServerEndpoints();
const [serverUrl, setServerUrl] = createSignal(initialEndpoints.ws);
const [serverHttpUrl, setServerHttpUrl] = createSignal(initialEndpoints.http);
const [authenticatedServerScope, setAuthenticatedServerScope] =
  createSignal<AuthenticatedServerScope | null>(null);
const [pendingAuthenticatedServerScope, setPendingAuthenticatedServerScope] =
  createSignal<AuthenticatedServerScope | null>(null);
const [profileUpdateNotice, setProfileUpdateNotice] = createSignal<ProfileUpdateNotice | null>(null);
const [identityChangeNotice, setIdentityChangeNotice] = createSignal<IdentityChangeNotice | null>(null);
const [bindingTransitioning, setBindingTransitioning] = createSignal(false);
const [originTransitioning, setOriginTransitioning] = createSignal(false);
const [originEpoch, setOriginEpoch] = createSignal(0);

function setServerEndpoints(wsRaw: string, httpRaw: string): ServerEndpointChange {
  const normalized = normalizeServerEndpoints(wsRaw, httpRaw);
  if (!normalized) throw new Error("Invalid or insecure server endpoint pair");
  const transportChanged = normalized.ws !== serverUrl() || normalized.http !== serverHttpUrl();
  const currentNamespaceOrigin = authenticatedServerScope()?.canonicalServerOrigin
    ?? canonicalServerOriginFromHttpUrl(serverHttpUrl());
  const originChanged = canonicalServerOriginFromHttpUrl(normalized.http)
    !== currentNamespaceOrigin;
  if (transportChanged) {
    endpointSelectionEpoch += 1;
    if (originChanged) beginOriginTransition();
    else beginBindingTransition();
  }
  setServerUrl(normalized.ws);
  setServerHttpUrl(normalized.http);
  try {
    localStorage.setItem(SERVER_ENDPOINTS_STORAGE_KEY, JSON.stringify(normalized));
  } catch {
    // The active session can still use the endpoint when storage is disabled.
  }
  return { originChanged, transportChanged };
}
const [servers, setServers] = createSignal<Server[]>([]);
const [channelsByServer, setChannelsByServer] = createSignal<Record<string, Channel[]>>({});

function currentWorkspaceScope(): WorkspaceRouteScope | null {
  const scope = authenticatedServerScope();
  return scope ? {
    canonicalServerOrigin: scope.canonicalServerOrigin,
    bindingGeneration: scope.bindingGeneration,
  } : null;
}

function navigationWorkspaceScope(): WorkspaceRouteScope | null {
  const live = currentWorkspaceScope();
  if (live) return live;
  if (bindingTransitioning() && !originTransitioning()) return workspaceRoute().scope;
  return null;
}

export function workspaceRouteMatchesScope(
  route: WorkspaceRoute,
  scope: WorkspaceRouteScope | null,
): boolean {
  if (route.kind === "home" && route.scope === null) return scope === null;
  return !!route.scope && !!scope
    && route.scope.canonicalServerOrigin === scope.canonicalServerOrigin
    && route.scope.bindingGeneration === scope.bindingGeneration;
}

function liveWorkspaceRoute(): WorkspaceRoute {
  const route = workspaceRoute();
  const scope = currentWorkspaceScope();
  if (workspaceRouteMatchesScope(route, scope)) return route;
  // A same-origin binding refresh may keep local reading, selection and draft
  // state visible while every network mutation remains unpublished and fails
  // closed. A real origin transition never receives this exception.
  if (!scope && bindingTransitioning() && !originTransitioning() && route.scope) return route;
  return { kind: "home", view: "overview", scope };
}

const activeServerId = () => {
  const route = liveWorkspaceRoute();
  return route.kind === "space" ? route.spaceId : null;
};
const activeChannelId = () => {
  const route = liveWorkspaceRoute();
  return route.kind === "space" ? route.roomId ?? null : null;
};
const activeConversationId = () => {
  const route = liveWorkspaceRoute();
  if (route.kind === "direct") return route.directId;
  if (route.kind === "circle") return route.circleId;
  if (route.kind !== "space" || !route.roomId) return null;
  return (channelsByServer()[route.spaceId] ?? [])
    .find((room) => room.id === route.roomId)?.conversationId ?? null;
};

function setActiveServerId(serverId: string | null): void {
  const scope = navigationWorkspaceScope();
  if (!serverId || !scope) {
    setWorkspaceRouteRaw({ kind: "home", view: "overview", scope });
    return;
  }
  const previous = liveWorkspaceRoute();
  setWorkspaceRouteRaw({
    kind: "space",
    spaceId: serverId,
    roomId: previous.kind === "space" && previous.spaceId === serverId ? previous.roomId : undefined,
    scope,
  });
}

function setActiveChannelId(roomId: string | null): void {
  const route = liveWorkspaceRoute();
  const scope = navigationWorkspaceScope();
  if (route.kind !== "space" || !scope) return;
  setWorkspaceRouteRaw({ kind: "space", spaceId: route.spaceId, roomId: roomId ?? undefined, scope });
}

function setActiveConversationId(conversationId: string | null): void {
  const route = liveWorkspaceRoute();
  const scope = navigationWorkspaceScope();
  if (!conversationId) {
    if (route.kind === "direct" || route.kind === "circle") {
      setWorkspaceRouteRaw({ kind: "home", view: "overview", scope });
    }
    return;
  }
  if (!scope) return;
  if (route.kind === "space") {
    const room = (channelsByServer()[route.spaceId] ?? [])
      .find((candidate) => candidate.conversationId === conversationId);
    if (room) setWorkspaceRouteRaw({ ...route, roomId: room.id, scope });
    return;
  }
  const conversation = conversations().find((candidate) => candidate.id === conversationId);
  setWorkspaceRouteRaw(conversation?.type === "group"
    ? { kind: "circle", circleId: conversationId, scope }
    : { kind: "direct", directId: conversationId, scope });
}

export type SenderKeyStatus = "checking" | "pending" | "ready" | "error";
const [senderKeyStatus, setSenderKeyStatus] = createSignal<Record<string, SenderKeyStatus>>({});
const [conversationCryptoDiagnostics, setConversationCryptoDiagnostics] = createSignal<
  Record<string, ConversationCryptoDiagnostic>
>({});
const [serverMembers, setServerMembers] = createSignal<Record<string, ServerMember[]>>({});
const [serverRoles, setServerRoles] = createSignal<Record<string, Role[]>>({});
const [pendingVeilLink, setPendingVeilLink] = createSignal<PendingVeilLink | null>(null);
const [pendingNodeAccessPass, setPendingNodeAccessPass] =
  createSignal<PendingNodeAccessPass | null>(null);
// Currently-open server settings overlay; null = closed.
const [serverSettingsId, setServerSettingsId] = createSignal<string | null>(null);
export type ServerSettingsSection = "overview" | "channels" | "roles" | "members" | "invites" | "danger";
const [serverSettingsSection, setServerSettingsSection] = createSignal<ServerSettingsSection>("overview");
// Typing indicators: conversationId → Set of identityKeys currently typing
const [typingUsers, setTypingUsers] = createSignal<Record<string, Set<string>>>({});
let typingTimers: Record<string, ReturnType<typeof setTimeout>> = {};
let lastTypingSent = 0;
// Reactions: messageId → { emoji → { userId, username }[] }
export type ReactionMap = Record<string, { userId: string; username: string }[]>;
const [reactions, setReactions] = createSignal<Record<string, ReactionMap>>({});
const rejectedOutgoingMessageIds = new Set<string>();
const acknowledgedOutgoingMessageIds = new Map<string, string>();
const discardedOutgoingMessageIds = new Set<string>();
const messageLoadGenerations = new Map<string, number>();
const [hasOlderMessages, setHasOlderMessages] = createSignal<Record<string, boolean>>({});
const extendedHistories = new Set<string>();
const senderKeyDistributionFlights = new Map<string, Promise<void>>();
const conversationReadRevisions = new Map<string, number>();
const conversationReadFlights = new Map<string, Promise<void>>();

function nextMessageLoadGeneration(conversationId: string): number {
  const generation = (messageLoadGenerations.get(conversationId) ?? 0) + 1;
  messageLoadGenerations.set(conversationId, generation);
  return generation;
}

function activeConversationIsVisible(conversationId: string): boolean {
  return activeConversationId() === conversationId
    && (!activeChannelId() || (screen() === "chat"
      && (typeof document === "undefined" || document.hasFocus())))
    && (typeof document === "undefined" || document.visibilityState !== "hidden");
}

function messagePreview(message: Message): string {
  if (message.pending && message.queuedDirect) return `Queued: ${message.text}`;
  if (message.failed) return `Not sent: ${message.text}`;
  if (message.deliveryUnknown) return `Delivery unknown: ${message.text}`;
  if (message.pending) return `Sending: ${message.text}`;
  return message.text;
}

function rendererMessagesFromStored(stored: StoredMessageDto[]): Message[] {
  return stored
    .filter((message) => !discardedOutgoingMessageIds.has(message.id))
    .map((message) => {
      const acknowledgedId = acknowledgedOutgoingMessageIds.get(message.id);
      const rejected = rejectedOutgoingMessageIds.has(message.id);
      return {
        id: acknowledgedId ?? message.id,
        conversationId: message.conversationId,
        senderName: message.isOwn
          ? "You"
          : (message.senderName?.trim() || "Unknown author"),
        senderUserId: message.senderUserId,
        senderKey: message.senderKey,
        senderSigningKey: message.senderSigningKey,
        senderProfileVersion: message.senderProfileVersion,
        senderProfileOrigin: message.senderProfileOrigin,
        senderOrigin: message.senderOrigin,
        senderAuthorContext: message.senderAuthorContext,
        text: message.text,
        timestamp: storedMessageTimestamp(message),
        isOwn: message.isOwn,
        pending: !acknowledgedId && !rejected && message.pending,
        ...(message.queuedDirect && !acknowledgedId && !rejected ? { queuedDirect: true } : {}),
        failed: !acknowledgedId && (message.failed || rejected),
        deliveryUnknown: !acknowledgedId && !rejected && message.deliveryUnknown,
        delivery: message.delivery,
        replyToId: message.replyToId
          ? acknowledgedOutgoingMessageIds.get(message.replyToId) ?? message.replyToId
          : undefined,
        attachments: message.attachments,
      } satisfies Message;
    });
}

// Keep full pagination in the visible chat. Inactive, persisted rows can
// always be paged back from SQLCipher. Never evict an unresolved local send.
export function trimInactiveHistory(rows: Message[], active: string | null): Message[] {
  const kept: Message[] = [];
  const counts = new Map<string, number>();
  for (let index = rows.length - 1; index >= 0; --index) {
    const m = rows[index];
    if (m.conversationId !== active && !m.pending && !m.failed && !m.deliveryUnknown && !m.queuedDirect) {
      const count = counts.get(m.conversationId) ?? 0;
      if (count >= 200 || (!count && counts.size >= 5)) continue;
      counts.set(m.conversationId, count + 1);
    }
    kept.push(m);
  }
  return kept.reverse();
}

function publishConversationMessages(
  conversationId: string,
  loaded: Message[],
): void {
  let merged: Message[] = [];
  setMessages((previous) => {
    const loadedIds = new Set(loaded.map((message) => message.id));
    const otherConversations = trimInactiveHistory(previous.filter(
      (message) => message.conversationId !== conversationId,
    ), activeConversationId());
    const localOnly = previous.filter(
      (message) => message.conversationId === conversationId
        && message.pending
        && !discardedOutgoingMessageIds.has(message.id)
        && !loadedIds.has(message.id),
    );
    // A delayed history query may have run just before a peer receipt.
    // Keep the stronger state of the same accepted outbound UUID.
    const known = new Map(previous.filter(m => m.conversationId === conversationId
      && m.isOwn && (m.delivery === "read" || m.delivery === "delivered"))
      .map(m => [m.id, m.delivery]));
    const byId = new Map(previous.filter(m=>m.conversationId===conversationId).map(m=>[m.id,m]));
    const current = loaded.map(m => {
      const status = known.get(m.id);
      const next = status && m.isOwn && m.delivery && m.delivery !== "read" && m.delivery !== status
        ? { ...m, delivery: status } : m;
      // Preserve Solid's row identity (and visible previews) on routine reload.
      const previousRow = byId.get(m.id);
      return previousRow === next || (previousRow && JSON.stringify(previousRow) === JSON.stringify(next))
        ? previousRow : next;
    });
    merged = [...otherConversations, ...current, ...localOnly];
    return merged;
  });
  updateConversationPreview(conversationId, merged);
}

function updateConversationPreview(conversationId: string, snapshot = messages()): void {
  const latest = snapshot
    .filter((message) => message.conversationId === conversationId)
    .reduce<Message | undefined>(
      (current, candidate) => !current || candidate.timestamp >= current.timestamp ? candidate : current,
      undefined,
    );
  setConversations((previous) => previous.map((conversation) =>
    conversation.id === conversationId
      ? {
        ...conversation,
        lastMessage: latest ? messagePreview(latest) : undefined,
        lastMessageTime: latest?.timestamp,
      }
      : conversation,
  ));
}

// Friends & Presence
export interface Friend {
  userId: string;
  username: string;
  status: number; // 0=unknown, 1=online, 2=offline, 3=away, 4=dnd
  lastSeen?: number;
}

export interface FriendRequest {
  requestId: string;
  fromUserId: string;
  fromUsername: string;
  message?: string;
  timestamp: number;
  outgoing: boolean;
}

const [friends, setFriends] = createSignal<Friend[]>([]);
const [friendRequests, setFriendRequests] = createSignal<FriendRequest[]>([]);
const [presenceMap, setPresenceMap] = createSignal<Record<string, number>>({});
const [friendDirectoryReady, setFriendDirectoryReady] = createSignal(false);
const [pinConfigured, setPinConfigured] = createSignal(false);
// identityKey → status

// Phase 6 — per-conversation crypto mode cache. The chat header reads
// from this signal to render the "MLS" badge instead of the legacy
// "Encrypted" label. Populated lazily on conversation activation and
// after a successful upgrade-to-MLS flow.
const [autoLockSeconds, setAutoLockSeconds] = createSignal(300);
let autoLockTimer: ReturnType<typeof setInterval> | null = null;
let lastActivityTouch = 0;

// Every native lock invalidates all asynchronous renderer work that was
// started by the previous unlocked session.  Checking only `screen()` is not
// enough: a slow IPC response can arrive after the user has already unlocked
// again and would otherwise repopulate the new session with stale plaintext.
let uiSessionEpoch = 0;
let uiSessionActive = true;
let endpointSelectionEpoch = 0;
const publishedServerScopesByOrigin = new Map<string, AuthenticatedServerScope>();
let connectionAttempt: {
  endpointKey: string;
  endpointSelectionEpoch: number;
  promise: Promise<string>;
} | null = null;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
let reconnectAttempt = 0;
let eventListenersInitialized = false;
let eventListenersInitialization: Promise<void> | null = null;

const RECONNECT_DELAYS_MS = [1_000, 2_000, 5_000, 10_000, 30_000] as const;

function cancelReconnectTimer(resetAttempt = false): void {
  if (reconnectTimer) clearTimeout(reconnectTimer);
  reconnectTimer = null;
  if (resetAttempt) reconnectAttempt = 0;
}

function scheduleReconnect(expectedEpoch: number, immediate = false): void {
  if (
    reconnectTimer
    || connected()
    || !isUiSessionEpochCurrent(expectedEpoch)
  ) return;

  const delay = immediate
    ? 0
    : RECONNECT_DELAYS_MS[Math.min(reconnectAttempt, RECONNECT_DELAYS_MS.length - 1)];
  if (!immediate) reconnectAttempt += 1;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    if (connected() || !isUiSessionEpochCurrent(expectedEpoch)) return;
    void appStore.connectToServer(true).catch((error) => {
      if (!(error instanceof StaleUiSessionError)) {
        console.warn("secure reconnect failed:", error);
      }
    });
  }, delay);
  setReconnecting(immediate);
}

export function routePendingNodeAccessPassScreen(
  next: Screen,
  hasPendingPass: boolean,
  isConnected: boolean,
): Screen {
  return hasPendingPass && !isConnected && next !== "locked" && next !== "onboarding"
    ? "onboarding"
    : next;
}

export function requirePendingEnrollmentAccountSwitch(
  currentScreen: Screen,
  pending: PendingNodeAccessPass | null,
  expectedFlowId: string,
  isConnected: boolean,
): string {
  if (
    currentScreen !== "onboarding"
    || isConnected
    || !pending
    || !/^[0-9a-f]{64}$/.test(expectedFlowId)
    || pending.flowId !== expectedFlowId
    || pending.expiresInSeconds <= 0
  ) {
    throw new Error("account switch requires the exact pending enrollment flow");
  }
  return expectedFlowId;
}

const setScreen: typeof setScreenRaw = ((value: Parameters<typeof setScreenRaw>[0]) => {
  const requested = typeof value === "function" ? value(screen()) : value;
  const next = routePendingNodeAccessPassScreen(
    requested,
    pendingNodeAccessPass() !== null,
    connected(),
  );
  if (!uiSessionActive && next !== "locked" && next !== "onboarding") return screen();
  return setScreenRaw(next);
}) as typeof setScreenRaw;

export function captureUiSessionEpoch(): number {
  return uiSessionEpoch;
}

export function isUiSessionEpochCurrent(epoch: number): boolean {
  return uiSessionActive && screen() !== "locked" && epoch === uiSessionEpoch;
}

export class StaleUiSessionError extends Error {
  constructor() {
    super("renderer session changed while IPC was in flight");
    this.name = "StaleUiSessionError";
  }
}

function requireCurrentUiSession(epoch: number): void {
  if (!isUiSessionEpochCurrent(epoch)) throw new StaleUiSessionError();
}

function rethrowIfStale(error: unknown): void {
  if (error instanceof StaleUiSessionError) throw error;
}

function acceptsSensitiveEvent(): boolean {
  return uiSessionActive
    && screen() !== "locked"
    && !originTransitioning()
    && !bindingTransitioning();
}

type NativeScopeTag = {
  serverScopeOrigin: string;
  serverBindingGeneration: string;
};

function nativeScopeTag(payload: unknown): NativeScopeTag | null {
  if (!payload || typeof payload !== "object") return null;
  const candidate = payload as Partial<NativeScopeTag>;
  if (
    typeof candidate.serverScopeOrigin !== "string"
    || typeof candidate.serverBindingGeneration !== "string"
  ) return null;
  return {
    serverScopeOrigin: candidate.serverScopeOrigin,
    serverBindingGeneration: candidate.serverBindingGeneration,
  };
}

export function nativeEventMatchesAuthenticatedScope(
  payload: unknown,
  scope: AuthenticatedServerScope | null,
): boolean {
  if (!scope) return false;
  const tag = nativeScopeTag(payload);
  return tag?.serverScopeOrigin === scope.canonicalServerOrigin
    && tag.serverBindingGeneration === scope.bindingGeneration;
}

export function validateAuthenticatedServerScope(
  value: unknown,
  expectedOrigin: string,
  continuityScope: AuthenticatedServerScope | null,
): AuthenticatedServerScope {
  const canonicalUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
  if (!value || typeof value !== "object") {
    throw new Error("native connection returned an invalid authenticated server scope");
  }
  const scope = value as Partial<AuthenticatedServerScope>;
  if (
    scope.canonicalServerOrigin !== expectedOrigin
    || typeof scope.userId !== "string"
    || !canonicalUuid.test(scope.userId)
    || typeof scope.bindingGeneration !== "string"
    || !/^[1-9][0-9]*$/.test(scope.bindingGeneration)
  ) {
    throw new Error("native connection returned an invalid authenticated server scope");
  }
  const validated = scope as AuthenticatedServerScope;
  if (
    continuityScope
    && (
      continuityScope.canonicalServerOrigin !== validated.canonicalServerOrigin
      || continuityScope.userId !== validated.userId
      || BigInt(validated.bindingGeneration) <= BigInt(continuityScope.bindingGeneration)
    )
  ) {
    throw new Error("native connection broke authenticated account continuity");
  }
  return validated;
}

function authenticatedScopesEqual(
  left: AuthenticatedServerScope | null,
  right: AuthenticatedServerScope | null,
): boolean {
  return left !== null
    && right !== null
    && left.userId === right.userId
    && left.canonicalServerOrigin === right.canonicalServerOrigin
    && left.bindingGeneration === right.bindingGeneration;
}

function requirePublishedMutationScope(): AuthenticatedServerScope {
  const scope = authenticatedServerScope();
  if (
    !connected()
    || bindingTransitioning()
    || originTransitioning()
    || !scope
  ) {
    throw new Error("authenticated server binding is not published for this action");
  }
  return scope;
}

// Native keeps this transfer bound to the unlocked account and rechecks the
// recipient before publishing. The same account can reconnect while it runs.
function requireTransferAccount(epoch: number, previous: AuthenticatedServerScope) {
  const current = authenticatedServerScope();
  if (epoch !== originEpoch() || !current || current.userId !== previous.userId
    || current.canonicalServerOrigin !== previous.canonicalServerOrigin) {
    throw new StaleUiSessionError();
  }
}

function requireCurrentMutationScope(
  sessionEpoch: number,
  scope: AuthenticatedServerScope,
): void {
  requireCurrentUiSession(sessionEpoch);
  if (!connected() || !authenticatedScopesEqual(authenticatedServerScope(), scope)) {
    throw new StaleUiSessionError();
  }
}

function authenticatedMutationScopeArgs(scope: AuthenticatedServerScope) {
  return {
    expectedServerOrigin: scope.canonicalServerOrigin,
    expectedBindingGeneration: scope.bindingGeneration,
  };
}

const UNSAFE_PROFILE_CHARACTER = /[\u00ad\u034f\u061c\u180e\u200b\u200e\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u206f\ufeff]/u;

function hasUnsafeProfileText(value: string, allowLineFeed: boolean): boolean {
  return UNSAFE_PROFILE_CHARACTER.test(value)
    || /\p{Cc}/u.test(allowLineFeed ? value.replaceAll("\n", "") : value);
}

export function validatedNetworkProfileView(
  value: unknown,
  scope: Pick<AuthenticatedServerScope, "canonicalServerOrigin">,
  expectedUserId: string,
  expectedIdentityKey: string,
): NetworkProfileView {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("native profile response is invalid");
  }
  const profile = value as Record<string, unknown>;
  const displayName = profile.displayName;
  const proofState = profile.proofState;
  const unsafeUsername = typeof profile.username === "string"
    && hasUnsafeProfileText(profile.username, false);
  const unsafeDisplayName = typeof displayName === "string"
    && hasUnsafeProfileText(displayName, false);
  const unsafeAbout = typeof profile.about === "string"
    && hasUnsafeProfileText(profile.about, true);
  if (
    profile.canonicalServerOrigin !== scope.canonicalServerOrigin
    || profile.userId !== expectedUserId
    || profile.identityKey !== expectedIdentityKey
    || typeof profile.username !== "string"
    || profile.username.length === 0
    || profile.username.length > 256
    || unsafeUsername
    || (displayName !== null && (typeof displayName !== "string" || displayName.length > 512))
    || unsafeDisplayName
    || typeof profile.about !== "string"
    || profile.about.length > 2048
    || unsafeAbout
    || (profile.avatarAssetId !== null && (typeof profile.avatarAssetId !== "string" || !/^[0-9a-f-]{36}$/.test(profile.avatarAssetId)))
    || (profile.avatarJpegBase64 !== null && (typeof profile.avatarJpegBase64 !== "string" || profile.avatarJpegBase64.length > 360_000))
    || (profile.avatarAssetId === null && profile.avatarJpegBase64 !== null)
    || typeof profile.profileVersion !== "string"
    || !/^(0|[1-9][0-9]*)$/.test(profile.profileVersion)
    || profile.profileVersion.length > 19
    || BigInt(profile.profileVersion) > 9223372036854775807n
    || typeof profile.profileUpdatedAt !== "string"
    || profile.profileUpdatedAt.length > 64
    || typeof profile.observedAt !== "string"
    || profile.observedAt.length > 64
    || ![
      "not_compared",
      "verified_on_this_device",
      "identity_changed",
      "current_account",
    ].includes(String(proofState))
  ) {
    throw new Error("native profile response changed its authenticated locator or schema");
  }
  return profile as unknown as NetworkProfileView;
}

export function validatedIdentityVerificationView(
  value: unknown,
  scope: Pick<AuthenticatedServerScope, "canonicalServerOrigin">,
  expectedUserId: string,
  expectedIdentityKey: string,
): IdentityVerificationView {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("native identity verification response is invalid");
  }
  const verification = value as Record<string, unknown>;
  if (
    verification.canonicalServerOrigin !== scope.canonicalServerOrigin
    || verification.userId !== expectedUserId
    || verification.identityKey !== expectedIdentityKey
    || typeof verification.signingKey !== "string"
    || !/^[0-9a-f]{64}$/.test(verification.signingKey)
    || /^0{64}$/.test(verification.signingKey)
    || verification.fingerprintVersion !== "account_v2"
    || typeof verification.fingerprintHex !== "string"
    || !/^[0-9a-f]{64}$/.test(verification.fingerprintHex)
    || typeof verification.fingerprintEmoji !== "string"
    || verification.fingerprintEmoji.length === 0
    || verification.fingerprintEmoji.length > 256
    || ![
      "not_compared",
      "verified_on_this_device",
      "identity_changed",
    ].includes(String(verification.proofState))
  ) {
    throw new Error("native identity verification response changed its locator or schema");
  }
  return verification as unknown as IdentityVerificationView;
}

export function validatedCachedIdentityProofView(
  value: unknown,
  expectedServerOrigin: string,
  expectedUserId: string,
  expectedIdentityKey: string,
): CachedIdentityProofView {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("native cached identity proof response is invalid");
  }
  const proof = value as Record<string, unknown>;
  if (
    proof.canonicalServerOrigin !== expectedServerOrigin
    || proof.userId !== expectedUserId
    || proof.identityKey !== expectedIdentityKey
    || ![
      "not_compared",
      "verified_on_this_device",
      "identity_changed",
    ].includes(String(proof.proofState))
    || "fingerprintHex" in proof
    || "fingerprintEmoji" in proof
    || "signingKey" in proof
  ) {
    throw new Error("native cached identity proof changed its locator or schema");
  }
  return proof as unknown as CachedIdentityProofView;
}

function acceptsAuthenticatedEvent(payload: unknown): boolean {
  return uiSessionActive
    && screen() !== "locked"
    && !originTransitioning()
    && !bindingTransitioning()
    && nativeEventMatchesAuthenticatedScope(payload, authenticatedServerScope());
}

function matchesPendingOrCurrentAuthenticatedScope(payload: unknown): boolean {
  if (!uiSessionActive || screen() === "locked") return false;
  return nativeEventMatchesAuthenticatedScope(payload, pendingAuthenticatedServerScope())
    || nativeEventMatchesAuthenticatedScope(payload, authenticatedServerScope());
}

function activateUiSession(expectedEpoch: number): boolean {
  if (expectedEpoch !== uiSessionEpoch) return false;
  uiSessionEpoch += 1;
  uiSessionActive = true;
  return true;
}

async function serializeConnectionAttempt(
  endpointKey: string,
  selectedEndpointEpoch: number,
  start: () => Promise<string>,
  forceAfterCurrent = false,
): Promise<string> {
  const existing = connectionAttempt;
  if (existing) {
    if (
      !forceAfterCurrent
      && existing.endpointKey === endpointKey
      && existing.endpointSelectionEpoch === selectedEndpointEpoch
    ) return existing.promise;
    // Native connect transitions are serialized. Wait for an older endpoint
    // attempt to reach its fail-closed boundary, then start the newly selected
    // origin instead of accidentally coalescing the two requests.
    try {
      await existing.promise;
    } catch {
      // The requested endpoint still needs its own attempt.
    }
    return serializeConnectionAttempt(endpointKey, selectedEndpointEpoch, start, false);
  }

  const attempt = start();
  connectionAttempt = { endpointKey, endpointSelectionEpoch: selectedEndpointEpoch, promise: attempt };
  try {
    return await attempt;
  } finally {
    if (connectionAttempt?.promise === attempt) connectionAttempt = null;
  }
}

function selectedEndpointKey(): string {
  return `${serverUrl()}\n${serverHttpUrl()}`;
}

async function readConversationDirectory() {
  const revision = unreadRevision;
  const rows = await invoke<Array<{
    id: string;
    type: string;
    name: string;
    serverOrigin?: string;
    peerUserId?: string;
    peerKey?: string;
    direct?: DirectPreferences;
    lastMessageAt?: string;
    unreadCount?: number;
  }>>("get_conversations");
  const unread: Record<string, number> = Object.create(null);
  for (const row of rows) {
    if (row.type === "channel" && Number.isSafeInteger(row.unreadCount) && row.unreadCount! > 0) {
      unread[row.id] = Math.min(row.unreadCount!, 2_147_483_647);
    }
  }
  const chats: Conversation[] = rows
    // Channels use a different send/decrypt workflow and live in channelsByServer.
    .filter((c) => c.type === "dm" || c.type === "group")
    .map((c) => ({
      id: c.id,
      type: c.type === "group" ? "group" : "dm",
      name: c.name || c.id.slice(0, 8),
      serverOrigin: c.serverOrigin,
      peerUserId: c.peerUserId,
      peerKey: c.peerKey,
      ...(c.type === 'dm' && c.direct ? { direct: c.direct } : {}),
      unreadCount: Number.isSafeInteger(c.unreadCount)
        && (c.unreadCount ?? -1) >= 0
        && (c.unreadCount ?? 0) <= 2_147_483_647
        ? c.unreadCount!
        : 0,
      lastMessageTime: c.lastMessageAt ? new Date(c.lastMessageAt).getTime() : undefined,
    }));
  return { chats, unread, revision };
}

function requireCurrentEndpointSelection(
  selectedEpoch: number,
  endpointKey: string,
): void {
  if (selectedEpoch !== endpointSelectionEpoch || endpointKey !== selectedEndpointKey()) {
    throw new StaleUiSessionError();
  }
}

function resetOriginScopedUiState(): void {
  setUserId(null);
  setConnected(false);
  setConversations([]);
  setRoomUnread({});
  setRoomAttention({});
  lastRoomToast = 0;
  setMessages([]);
  rejectedOutgoingMessageIds.clear();
  acknowledgedOutgoingMessageIds.clear();
  discardedOutgoingMessageIds.clear();
  messageLoadGenerations.clear();
  setHasOlderMessages({});
  extendedHistories.clear();
  conversationReadRevisions.clear();
  conversationReadFlights.clear();
  setActiveConversationId(null);
  setServers([]);
  setActiveServerId(null);
  setChannelsByServer({});
  setActiveChannelId(null);
  setSenderKeyStatus({});
  setConversationCryptoDiagnostics({});
  setServerMembers({});
  setServerRoles({});
  setServerSettingsId(null);
  Object.values(typingTimers).forEach(clearTimeout);
  typingTimers = {};
  lastTypingSent = 0;
  setTypingUsers({});
  setReactions({});
  setFriends([]);
  setFriendRequests([]);
  setPresenceMap({});
  setFriendDirectoryReady(false);
  setProfileUpdateNotice(null);
  setIdentityChangeNotice(null);
}

function beginBindingTransition(serverSettingsFallback: "chat" | "settings" = "chat"): void {
  cancelReconnectTimer();
  decisionDialog.cancelAll();
  uiSessionEpoch += 1;
  // Enter read-only mode before removing the scope. Otherwise reactive
  // consumers briefly see Home and discard the current Direct's draft.
  setBindingTransitioning(true);
  setAuthenticatedServerScope(null);
  setPendingAuthenticatedServerScope(null);
  setProfileUpdateNotice(null);
  setIdentityChangeNotice(null);
  setConnected(false);
  conversationReadRevisions.clear();
  conversationReadFlights.clear();
  setUserId(null);
  setReconnecting(true);
  setFriends([]);
  setFriendRequests([]);
  setPresenceMap({});
  setFriendDirectoryReady(false);
  Object.values(typingTimers).forEach(clearTimeout);
  typingTimers = {};
  lastTypingSent = 0;
  setTypingUsers({});
  if (screen() === "serverSettings") setScreen(serverSettingsFallback);
}

function beginOriginTransition(): void {
  beginBindingTransition("settings");
  cancelReconnectTimer(true);
  setOriginEpoch((value) => value + 1);
  setOriginTransitioning(true);
  resetOriginScopedUiState();
}

function clearSensitiveUi(): void {
  cancelReconnectTimer(true);
  decisionDialog.cancelAll();
  setReconnecting(false);
  uiSessionEpoch += 1;
  uiSessionActive = false;
  setScreen("locked");
  setIdentity(null);
  setPendingVeilLink(null);
  setPendingNodeAccessPass(null);
  setAuthenticatedServerScope(null);
  setPendingAuthenticatedServerScope(null);
  setBindingTransitioning(false);
  setOriginTransitioning(false);
  publishedServerScopesByOrigin.clear();
  setOriginEpoch((value) => value + 1);
  resetOriginScopedUiState();
}

// ─── JSON ↔ store-type adapters (snake_case from Rust ↔ camelCase) ────

function serverFromJSON(v: any): Server {
  return {
    id: v.id,
    name: v.name,
    description: v.description ?? undefined,
    ownerId: v.owner_id,
  };
}

function channelFromJSON(v: any): Channel {
  return {
    id: v.id,
    serverId: v.server_id,
    conversationId: v.conversation_id ?? undefined,
    name: v.name,
    channelType: v.channel_type ?? 0,
    categoryId: v.category_id ?? undefined,
    position: v.position ?? 0,
    topic: v.topic ?? undefined,
    nsfw: !!v.nsfw,
    slowmodeSecs: v.slowmode_secs ?? 0,
  };
}

// The member endpoint is nested under /servers/{id}. Its rows do not
// repeat the Space id. Never infer this scope from the current selection.
function memberFromJSON(v: any, serverId: string): ServerMember {
  if (v.server_id != null && v.server_id !== serverId) throw Error("member belongs to another Space");
  return {
    serverId,
    userId: v.user_id,
    identityKey: typeof v.identity_key === "string" ? v.identity_key : undefined,
    username: v.username,
    nickname: v.nickname ?? undefined,
    roleIds: Array.isArray(v.role_ids) ? v.role_ids : [],
    joinedAt: v.joined_at,
  };
}

function roleFromJSON(v: any): Role {
  return {
    id: v.id,
    serverId: v.server_id,
    name: v.name,
    permissions: Number(v.permissions ?? 0),
    position: v.position ?? 0,
    color: v.color ?? undefined,
    isDefault: !!v.is_default,
    hoist: !!v.hoist,
    mentionable: !!v.mentionable,
  };
}

function cryptoDiagnosticFromJSON(value: any): ConversationCryptoDiagnostic | null {
  if (
    !value
    || typeof value.conversationId !== "string"
    || typeof value.code !== "string"
    || typeof value.detail !== "string"
  ) return null;
  return {
    conversationId: value.conversationId,
    code: value.code,
    detail: value.detail,
  };
}

function replaceConversationCryptoDiagnostics(values: unknown[]): void {
  const next: Record<string, ConversationCryptoDiagnostic> = {};
  for (const value of values) {
    const diagnostic = cryptoDiagnosticFromJSON(value);
    if (diagnostic) next[diagnostic.conversationId] = diagnostic;
  }
  setConversationCryptoDiagnostics(next);
}

function upsertConversationCryptoDiagnostic(value: unknown): void {
  const diagnostic = cryptoDiagnosticFromJSON(value);
  if (!diagnostic) return;
  setConversationCryptoDiagnostics((previous) => ({
    ...previous,
    [diagnostic.conversationId]: diagnostic,
  }));
}

export function validatedAvailableConversation(
  value: unknown,
  expectedServerOrigin: string,
): Conversation {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("native conversation discovery payload is invalid");
  }
  const candidate = value as Record<string, unknown>;
  const canonicalUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
  const conversationId = candidate.conversationId;
  const conversationType = candidate.conversationType;
  const conversationName = candidate.conversationName;
  const peerUserId = candidate.conversationPeerUserId;
  if (
    typeof conversationId !== "string"
    || !canonicalUuid.test(conversationId)
    || !["dm", "group", "channel"].includes(String(conversationType))
    || typeof conversationName !== "string"
    || new TextEncoder().encode(conversationName).length > 256
    || candidate.serverOrigin !== expectedServerOrigin
    || (peerUserId !== null && peerUserId !== undefined
      && (typeof peerUserId !== "string" || !canonicalUuid.test(peerUserId)))
    || (conversationType === "dm" && typeof peerUserId !== "string")
    || (conversationType !== "dm" && peerUserId !== null && peerUserId !== undefined)
  ) {
    throw new Error("native conversation discovery changed its origin or schema");
  }
  return {
    id: conversationId,
    type: conversationType as Conversation["type"],
    name: conversationName.trim() || conversationId.slice(0, 8),
    serverOrigin: expectedServerOrigin,
    peerUserId: peerUserId as string | undefined,
    unreadCount: 0,
  };
}

export const appStore = {
  screen,
  setScreen,
  identity,
  setIdentity,
  userId,
  setUserId,
  conversations,
  setConversations,
  workspaceRoute: liveWorkspaceRoute,
  activeConversationId,
  setActiveConversationId,
  messages,
  setMessages,
  isSidebarCollapsed,
  setSidebarCollapsed,
  connected,
  reconnecting,
  serverUrl,
  serverHttpUrl,
  setServerEndpoints,
  authenticatedServerScope,
  pendingAuthenticatedServerScope,
  profileUpdateNotice,
  identityChangeNotice,
  bindingTransitioning,
  originTransitioning,
  originEpoch,
  servers,
  setServers,
  activeServerId,
  setActiveServerId,
  channelsByServer,
  activeChannelId,
  setActiveChannelId,
  senderKeyStatus,
  conversationCryptoDiagnostics,
  activeConversationCryptoDiagnostic: () => {
    const conversationId = activeConversationId();
    return conversationId ? conversationCryptoDiagnostics()[conversationId] ?? null : null;
  },
  serverMembers,
  serverRoles,
  pendingVeilLink,
  pendingNodeAccessPass,
  serverSettingsId,
  serverSettingsSection,
  roomUnread,
  roomAttention,
  pinRevision, circleReadRevision, circleRosterRevision,
  async setDirectPreference(chat: Conversation, action: DirectPreferences["mode"] | "pin" | "unpin" | "block" | "unblock") {
    const scope = requirePublishedMutationScope();
    if (chat.type !== "dm" || !chat.peerUserId || !chat.peerKey || scope.canonicalServerOrigin !== chat.serverOrigin) {
      throw new Error("Direct identity unavailable");
    }
    const direct = await invoke<DirectPreferences>("set_direct_preference", {
      conversationId: chat.id, peerId: chat.peerUserId, peerKey: chat.peerKey, action,
      expectedBinding: { expectedServerOrigin: scope.canonicalServerOrigin, expectedBindingGeneration: scope.bindingGeneration },
    });
    if (authenticatedServerScope() !== scope) return;
    setConversations(previous => previous.map(c =>
      c.type === "dm" && c.peerKey === chat.peerKey && c.peerUserId === chat.peerUserId && c.serverOrigin === chat.serverOrigin
        ? { ...c, direct } : c));
    if (direct.blocked) setTypingUsers(previous => ({ ...previous, [chat.id]: new Set<string>() }));
  },
  setServerSettingsSection,
  typingUsers,
  reactions,
  friends,
  friendRequests,
  presenceMap,
  friendDirectoryReady,
  autoLockSeconds,
  notifyMessagingStateReset: async (): Promise<boolean> => {
    const reset = await invoke<boolean>("take_messaging_state_reset_notice");
    if (reset) {
      // State-only consumers do not need an eager UI dependency. Resolve the
      // visual notification only for an account that actually crossed the
      // v0.3 messaging-state boundary.
      const { toast } = await import("@/components/ui/toast");
      toast.warning(
        "Secure messaging state refreshed",
        "Veil cleared pre-v0.3 message history and session keys. Your account, trusted devices and Node settings were preserved.",
      );
    }
    return reset;
  },
  activeConversation: () => {
    const id = activeConversationId();
    if (!id) return null;
    const real = conversations().find((c) => c.id === id);
    // An active server channel is an explicit security/UI kind even if its
    // backing conversation has also arrived through the generic DB list.
    const sid = activeServerId();
    const cid = activeChannelId();
    if (sid && cid) {
      const ch = (channelsByServer()[sid] ?? []).find((c) => c.id === cid && c.conversationId === id);
      if (ch) {
        return {
          ...real,
          id,
          type: "channel",
          name: `# ${ch.name}`,
          unreadCount: roomUnread()[id] ?? 0,
          online: false,
        } satisfies Conversation;
      }
    }
    if (real) return real;
    return null;
  },

  selectConversation: (id: string) => {
    if (!acceptsSensitiveEvent()) return;
    // Selecting a DM clears any active server/channel context
    setActiveServerId(null);
    setActiveChannelId(null);
    setActiveConversationId(id);
    void appStore.markConversationRead(id);
  },

  /**
   * Navigate to an already-retained local DM while the same origin is
   * reconnecting. This never creates state, accepts no remote event payload,
   * and remains blocked across lock or origin transitions.
   */
  selectRetainedLocalDm: (id: string): boolean => {
    if (
      !uiSessionActive
      || screen() === "locked"
      || originTransitioning()
      || !conversations().some((conversation) => conversation.id === id && conversation.type === "dm")
    ) return false;
    setActiveServerId(null);
    setActiveChannelId(null);
    setActiveConversationId(id);
    return true;
  },

  resolveChannelContext: async (conversationId: string): Promise<{ serverId: string; channelId: string } | null> => {
    const findLoaded = () => {
      for (const [serverId, channels] of Object.entries(channelsByServer())) {
        const channel = channels.find((candidate) => candidate.conversationId === conversationId);
        if (channel) return { serverId, channelId: channel.id };
      }
      return null;
    };
    const loaded = findLoaded();
    if (loaded) return loaded;

    // Legacy server/channel cache rows have no origin column. Until the cache
    // schema is origin-scoped, a bare conversation UUID must not navigate into
    // a possibly colliding server on another self-hosted instance.
    return null;
  },

  addMessage: (msg: Message, room = false) => {
    if (!acceptsSensitiveEvent()) return;
    // WebSocket replay/reconnect may surface the same durable message again.
    // Do not duplicate either the visible row or its unread badge.
    if (messages().some((existing) => existing.id === msg.id)) return;
    const readNow = !msg.isOwn && activeConversationIsVisible(msg.conversationId);
    if (room && !msg.isOwn && !readNow) {
      ++unreadRevision;
      setRoomUnread(prev => ({ ...prev, [msg.conversationId]: (prev[msg.conversationId] ?? 0) + 1 }));
      void locateUnreadRooms();
    }
    setMessages((prev) => [...prev, msg]);
    // Update conversation's last message
    setConversations((prev) =>
      prev.map((c) =>
        c.id === msg.conversationId
          ? {
            ...c,
            lastMessage: msg.text,
            lastMessageTime: msg.timestamp,
            unreadCount: msg.isOwn || readNow ? c.unreadCount : c.unreadCount + 1,
          }
          : c,
      ),
    );
    if (readNow) void appStore.markConversationRead(msg.conversationId);
  },

  /**
   * Clear and durably persist device-local unread state. Multiple live events
   * coalesce, while a revision arriving during IPC forces one final write so
   * the SQLCipher cursor cannot lag behind the visible timeline.
   */
  markConversationRead: (conversationId: string): Promise<void> => {
    if (!acceptsSensitiveEvent()) return Promise.resolve();
    if (roomUnread()[conversationId] || roomAttention()[conversationId] || activeChannelId()) {
      ++unreadRevision;
      setRoomUnread(prev => ({ ...prev, [conversationId]: 0 }));
      setRoomAttention(prev => ({ ...prev, [conversationId]: false }));
    }
    setConversations((previous) => previous.map((conversation) =>
      conversation.id === conversationId && conversation.unreadCount !== 0
        ? { ...conversation, unreadCount: 0 }
        : conversation,
    ));
    const scope = authenticatedServerScope();
    if (!scope) return Promise.resolve();

    conversationReadRevisions.set(
      conversationId,
      (conversationReadRevisions.get(conversationId) ?? 0) + 1,
    );
    const existing = conversationReadFlights.get(conversationId);
    if (existing) return existing;

    const sessionEpoch = captureUiSessionEpoch();
    let flight!: Promise<void>;
    flight = (async () => {
      try {
        while (true) {
          const revision = conversationReadRevisions.get(conversationId) ?? 0;
          await invoke("mark_conversation_read", {
            conversationId,
            ...authenticatedMutationScopeArgs(scope),
          });
          requireCurrentUiSession(sessionEpoch);
          if (!authenticatedScopesEqual(authenticatedServerScope(), scope)) {
            throw new StaleUiSessionError();
          }
          if ((conversationReadRevisions.get(conversationId) ?? 0) === revision) break;
        }
      } catch (error) {
        if (!(error instanceof StaleUiSessionError)) {
          console.warn("persist conversation read state failed:", error);
          void appStore.loadConversations();
        }
      } finally {
        if (conversationReadFlights.get(conversationId) === flight) {
          conversationReadFlights.delete(conversationId);
        }
      }
    })();
    conversationReadFlights.set(conversationId, flight);
    return flight;
  },

  /** Connect to Veil gateway and publish one native-authenticated namespace. */
  connectToServer: (forceAfterCurrent = false) => {
    if (!eventListenersInitialized) {
      return Promise.reject(
        new Error("authenticated transport requires the complete native event listener set"),
      );
    }
    const requestedServerUrl = serverUrl();
    const requestedHttpUrl = serverHttpUrl();
    const expectedOrigin = canonicalServerOriginFromHttpUrl(requestedHttpUrl);
    const endpointKey = `${requestedServerUrl}\n${requestedHttpUrl}`;
    const selectedEndpointEpoch = endpointSelectionEpoch;
    return serializeConnectionAttempt(endpointKey, selectedEndpointEpoch, async () => {
      // A queued B attempt must never start after the user has already chosen
      // endpoint C. Check before touching renderer or native transport state.
      requireCurrentEndpointSelection(selectedEndpointEpoch, endpointKey);
      const continuityScope = publishedServerScopesByOrigin.get(expectedOrigin) ?? null;
      const settingsBeforeReconnect = screen() === "serverSettings" ? serverSettingsId() : null;
      beginBindingTransition();
      const sessionEpoch = captureUiSessionEpoch();
      try {
        requireCurrentEndpointSelection(selectedEndpointEpoch, endpointKey);
        const nativeScope = await invoke<unknown>("connect_to_server", {
          serverUrl: requestedServerUrl,
          serverHttpUrl: requestedHttpUrl,
        });
        requireCurrentUiSession(sessionEpoch);
        requireCurrentEndpointSelection(selectedEndpointEpoch, endpointKey);
        const scope = validateAuthenticatedServerScope(
          nativeScope,
          expectedOrigin,
          continuityScope,
        );
        setPendingAuthenticatedServerScope(scope);
        const diagnostics = await invoke<ConversationCryptoDiagnostic[]>(
          "get_conversation_crypto_diagnostics",
        );
        requireCurrentUiSession(sessionEpoch);
        requireCurrentEndpointSelection(selectedEndpointEpoch, endpointKey);
        // An authenticated transport without published X3DH prekeys cannot
        // safely receive new DMs. Treat prekey publication as part of connect.
        await invoke("upload_prekeys", { serverHttpUrl: requestedHttpUrl });
        requireCurrentUiSession(sessionEpoch);
        requireCurrentEndpointSelection(selectedEndpointEpoch, endpointKey);
        // Only a Direct from the last published account can be restored. Read
        // the newly bound local directory before releasing the event stream.
        const route = workspaceRoute();
        const previous = route.kind === "direct" && workspaceRouteMatchesScope(route, continuityScope)
          ? conversations().find((c) => c.type === "dm" && c.id === route.directId)
          : undefined;
        const directory = previous?.peerUserId && previous.peerKey && previous.serverOrigin === expectedOrigin
          ? await readConversationDirectory().catch(() => null)
          : null;
        requireCurrentUiSession(sessionEpoch);
        requireCurrentEndpointSelection(selectedEndpointEpoch, endpointKey);
        await invoke("confirm_authenticated_session_scope", {
          userId: scope.userId,
          canonicalServerOrigin: scope.canonicalServerOrigin,
          bindingGeneration: scope.bindingGeneration,
        });
        requireCurrentUiSession(sessionEpoch);
        requireCurrentEndpointSelection(selectedEndpointEpoch, endpointKey);
        if (!authenticatedScopesEqual(pendingAuthenticatedServerScope(), scope)) {
          throw new StaleUiSessionError();
        }

        replaceConversationCryptoDiagnostics(diagnostics);
        const restoreDirect = previous && workspaceRoute() === route && directory?.chats.some((c) =>
          c.type === "dm" && c.id === previous.id && c.serverOrigin === expectedOrigin
          && c.peerUserId === previous.peerUserId && c.peerKey === previous.peerKey);
        // Recover only from freshly authorized directory rows. Never render
        // a previously visible Room while checking a new membership epoch.
        const priorSpace = route.kind === "space" && workspaceRouteMatchesScope(route, continuityScope)
          && scope.userId === continuityScope?.userId ? route : null;
        const oldRoom = priorSpace && channelsByServer()[priorSpace.spaceId]?.find(r => r.id === priorSpace.roomId);
        const oldSpace = priorSpace && servers().find(s => s.id === priorSpace.spaceId);
        let restored: { space: Server; rooms: Channel[]; members: ServerMember[]; roles: Role[] } | undefined;
        if (priorSpace && oldSpace && !originTransitioning()) {
          const serverId = priorSpace.spaceId;
          const args = { serverId, serverHttpUrl: requestedHttpUrl, userId: scope.userId };
          const bound = { ...args, ...authenticatedMutationScopeArgs(scope) };
          try {
            const [spaces, rooms, members, roles] = await Promise.all([
              invoke<any[]>("list_servers", { serverHttpUrl: requestedHttpUrl, userId: scope.userId }),
              invoke<any[]>("list_channels", bound),
              invoke<any[]>("list_server_members", bound),
              invoke<any[]>("list_roles", args),
            ]);
            const space = spaces.map(serverFromJSON).find(s => s.id === serverId);
            if (space && space.ownerId === oldSpace.ownerId && members.some(m => m.user_id === scope.userId)
              && rooms.every(r => r.server_id === serverId) && roles.every(r => r.server_id === serverId)) {
              restored = { space, rooms: rooms.map(channelFromJSON),
                members: members.map(m => memberFromJSON(m, serverId)), roles: roles.map(roleFromJSON) };
            }
          } catch { /* A removed member returns Home without cached grants. */ }
          requireCurrentUiSession(sessionEpoch);
          requireCurrentEndpointSelection(selectedEndpointEpoch, endpointKey);
        }
        let reopenSettings = false;
        batch(() => {
          // Other Spaces must fetch their directories when next selected.
          setChannelsByServer({});
          setServerRoles({});
          setServerMembers({});
          setAuthenticatedServerScope(scope);
          if (directory) {
            setConversations(directory.chats);
            if (directory.revision === unreadRevision) setRoomUnread(directory.unread);
          }
          const nextScope = currentWorkspaceScope()!;
          if (priorSpace && workspaceRoute() === route && screen() === "chat") {
            const id = priorSpace.spaceId;
            if (restored) {
              setServers(current => current.map(s => s.id === id ? restored!.space : s));
              setChannelsByServer({ [id]: restored.rooms });
              setServerRoles({ [id]: restored.roles });
              setServerMembers({ [id]: restored.members });
              const room = oldRoom && restored.rooms.find(r => r.id === oldRoom.id
                && r.conversationId === oldRoom.conversationId && r.channelType === 0);
              setWorkspaceRouteRaw({ kind: "space", spaceId: id, roomId: room?.id, scope: nextScope });
              reopenSettings = id === settingsBeforeReconnect && serverSettingsId() === id;
              return;
            }
          }
          setWorkspaceRouteRaw(restoreDirect && previous
            ? { kind: "direct", directId: previous.id, scope: nextScope }
            : { kind: "home", view: "overview", scope: nextScope });
        });
        setPendingAuthenticatedServerScope(null);
        publishedServerScopesByOrigin.set(scope.canonicalServerOrigin, scope);
        setOriginTransitioning(false);
        setUserId(scope.userId);
        setConnected(true);
        setPendingNodeAccessPass(null);
        setReconnecting(false);
        setBindingTransitioning(false);
        if (reopenSettings && screen() === "chat") setScreen("serverSettings");
        reconnectAttempt = 0;

        // Renderer hydration is generation-guarded but deliberately not part
        // of the serialized native bind. A disconnect during hydration can now
        // queue a real reconnect instead of coalescing with a dead attempt.
        void (async () => {
          try {
            if (!directory) await appStore.loadConversations();
            requireCurrentUiSession(sessionEpoch);
            if (!authenticatedScopesEqual(authenticatedServerScope(), scope)) {
              throw new StaleUiSessionError();
            }
            const selectedConversation = activeConversationId();
            if (selectedConversation) {
              await appStore.loadMessages(selectedConversation);
              requireCurrentUiSession(sessionEpoch);
              if (activeConversationIsVisible(selectedConversation)) {
                await appStore.markConversationRead(selectedConversation);
                requireCurrentUiSession(sessionEpoch);
              }
            }
            appStore.requestFriendList();
            appStore.sendPresence(1); // ONLINE
            void appStore.loadServers();
            await Promise.allSettled(
              conversations()
                .filter((conversation) => conversation.type === "group")
                .map((conversation) => appStore.getGroupMembers(conversation.id)),
            );
            requireCurrentUiSession(sessionEpoch);
          } catch (error) {
            if (!(error instanceof StaleUiSessionError)) {
              console.warn("authenticated renderer hydration failed:", error);
            }
          }
        })();
        return scope.userId;
      } catch (e) {
        rethrowIfStale(e);
        requireCurrentUiSession(sessionEpoch);
        requireCurrentEndpointSelection(selectedEndpointEpoch, endpointKey);
        console.error("connect failed:", e);
        setAuthenticatedServerScope(null);
        setPendingAuthenticatedServerScope(null);
        setBindingTransitioning(true);
        setConnected(false);
        setUserId(null);
        scheduleReconnect(sessionEpoch);
        throw e;
      }
    }, forceAfterCurrent);
  },

  ensureConnected: () => {
    if (connected() || !acceptsSensitiveEvent()) return;
    scheduleReconnect(captureUiSessionEpoch(), true);
  },

  retryConnection: () => {
    const sessionEpoch = captureUiSessionEpoch();
    if (screen() !== "chat" || !identity() || !eventListenersInitialized
      || connected() || reconnecting() || !isUiSessionEpochCurrent(sessionEpoch)) return;
    cancelReconnectTimer();
    scheduleReconnect(sessionEpoch, true);
  },

  refreshConversationCryptoDiagnostics: async (): Promise<void> => {
    const sessionEpoch = captureUiSessionEpoch();
    const diagnostics = await invoke<ConversationCryptoDiagnostic[]>(
      "get_conversation_crypto_diagnostics",
    );
    requireCurrentUiSession(sessionEpoch);
    replaceConversationCryptoDiagnostics(diagnostics);
  },

  /** Send a text message to the active conversation. */
  sendMessage: async (text: string, replyToId?: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const convId = activeConversationId();
    if (!convId) return;
    const mutationScope = requirePublishedMutationScope();
    const quarantine = conversationCryptoDiagnostics()[convId];
    if (quarantine) {
      throw new Error(
        `Conversation cryptography is unavailable (${quarantine.code}): ${quarantine.detail}`,
      );
    }
    try {
      const conversation = appStore.activeConversation();
      if (conversation?.type === "group" || conversation?.type === "channel") {
        // Revalidate the exact permission-filtered roster before every group or
        // server-channel send. The native command is a no-op when the current
        // generation is already distributed, and creates/distributes a fresh
        // generation when rotation is required.
        await appStore.distributeSenderKey(convId);
        requireCurrentMutationScope(sessionEpoch, mutationScope);
      }
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      const acceptance = validatedMessageSendAcceptance(await invoke("send_message", {
        conversationId: convId,
        text,
        replyToId: replyToId ?? null,
        ...authenticatedMutationScopeArgs(mutationScope),
      }));
      if (
        conversation?.type === "dm"
        && !replyToId
        && acceptance.kind !== "durable_direct"
      ) {
        throw new Error("Direct text was not accepted by the native outbox");
      }
      if (acceptance.kind === "durable_direct") {
        // A changed transport scope cannot revoke an already committed intent.
        // Revalidate only publication, never turn its receipt into a rejection.
        if (
          isUiSessionEpochCurrent(sessionEpoch)
          && authenticatedScopesEqual(authenticatedServerScope(), mutationScope)
        ) {
          void appStore.loadMessages(convId).catch(() => {});
        }
        return acceptance;
      }
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      // Native acceptance already committed the outgoing row (and, for
      // Direct text, its exact outbox payload), even if transport is blocked.
      // The gateway filters
      // the sender from broadcast, so we won't get a veil://message echo.
      // Refresh from DB to display the just-sent message exactly once.
      appStore.loadMessages(convId).catch(() => {});
      return acceptance;
    } catch (e) {
      rethrowIfStale(e);
      console.error("send failed:", e);
      // Failures after the durable insert are represented by a Failed row;
      // refresh it before returning control to the composer. Failures before
      // insertion simply leave the existing timeline unchanged.
      await appStore.loadMessages(convId);
      throw e;
    }
  },

  listAttachmentTransfers: async (): Promise<TransferEntry[]> => {
    const scope = requirePublishedMutationScope();
    const epoch = captureUiSessionEpoch();
    const rows = await invoke<TransferEntry[]>("list_attachment_transfers", {
      expectedBinding: authenticatedMutationScopeArgs(scope),
    });
    requireCurrentMutationScope(epoch, scope);
    return rows;
  },

  resumeAttachmentTransfer: async (entry: TransferEntry, automatic: boolean, progress: IpcChannel<AttachmentProgress>) => {
    const scope = requirePublishedMutationScope();
    const epoch = originEpoch();
    if (entry.group && entry.conversationId) {
      const sessionEpoch = captureUiSessionEpoch();
      await appStore.distributeSenderKey(entry.conversationId);
      requireCurrentMutationScope(sessionEpoch, scope);
    }
    const done = await invoke<{ conversationId: string | null } | null>("resume_attachment_transfer", {
      id: entry.id, automatic, expectedBinding: authenticatedMutationScopeArgs(scope), progress,
    });
    requireTransferAccount(epoch, scope);
    if (done?.conversationId && activeConversationId() === done.conversationId) {
      await appStore.loadMessages(done.conversationId);
    }
    return !!done;
  },

  /** Pick, sanitize, stream-encrypt, and send files through native code. */
  sendAttachments: async (
    text: string,
    progress: IpcChannel<AttachmentProgress>,
    replyToId?: string,
    dropCapability?: string,
  ): Promise<boolean> => {
    const sessionEpoch = captureUiSessionEpoch();
    const transferEpoch = originEpoch();
    const convId = activeConversationId();
    if (!convId) return false;
    const mutationScope = requirePublishedMutationScope();
    const quarantine = conversationCryptoDiagnostics()[convId];
    if (quarantine) {
      throw new Error(
        `Conversation cryptography is unavailable (${quarantine.code}): ${quarantine.detail}`,
      );
    }
    try {
      const conversation = appStore.activeConversation();
      if (conversation?.type === "group" || conversation?.type === "channel") {
        await appStore.distributeSenderKey(convId);
        requireCurrentMutationScope(sessionEpoch, mutationScope);
      }
      const sequence = await invoke<number | null>("send_attachment_message", {
        conversationId: convId,
        progress,
        text,
        replyToId: replyToId ?? null,
        dropCapability: dropCapability ?? null,
        expectedBinding: authenticatedMutationScopeArgs(mutationScope),
      });
      if (sequence === null) return false;
      requireTransferAccount(transferEpoch, mutationScope);
      await appStore.loadMessages(convId);
      return true;
    } catch (error) {
      rethrowIfStale(error);
      if (transferEpoch === originEpoch()) await appStore.loadMessages(convId);
      throw error;
    }
  },

  saveAttachment: async (messageId: string, ordinal: number, progress: IpcChannel<AttachmentProgress>): Promise<string | null> => {
    const transferEpoch = originEpoch();
    const mutationScope = requirePublishedMutationScope();
    const result = await invoke<string | null>("save_message_attachment", {
      messageId,
      ordinal,
      progress,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireTransferAccount(transferEpoch, mutationScope);
    return result;
  },

  createAttachmentMediaSource: async (messageId: string, ordinal: number): Promise<string> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    const result = await invoke<string>("create_attachment_media_source", {
      messageId,
      ordinal,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    if (!/^(?:veilfile:\/\/localhost|http:\/\/veilfile\.localhost)\/[0-9a-f]{64}$/.test(result)) {
      throw new Error("native media source violated its capability contract");
    }
    try {
      requireCurrentMutationScope(sessionEpoch, mutationScope);
    } catch (error) {
      void invoke("close_media_source", { url: result }).catch(() => {});
      throw error;
    }
    return result;
  },

  listPushSubscriptions: async (): Promise<PushSubscription[]> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    const result = await invoke<PushSubscription[]>("list_push_subscriptions", {
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    return result;
  },

  deletePushSubscription: async (subscriptionId: string): Promise<void> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    await invoke("delete_push_subscription", {
      subscriptionId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
  },

  updatePushSubscriptionPolicy: async (
    subscriptionId: string,
    policy: { enabled?: boolean; muteSeconds?: number },
  ): Promise<void> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    await invoke("update_push_subscription_policy", {
      subscriptionId,
      enabled: policy.enabled ?? null,
      muteSeconds: policy.muteSeconds ?? null,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
  },

  discardFailedMessage: async (localMessageId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    const existing = messages().find((message) => message.id === localMessageId);
    const conversationId = existing?.conversationId;
    discardedOutgoingMessageIds.add(localMessageId);
    if (conversationId) nextMessageLoadGeneration(conversationId);
    try {
      await invoke("discard_failed_outgoing_message", {
        localMessageId,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      rejectedOutgoingMessageIds.delete(localMessageId);
      acknowledgedOutgoingMessageIds.delete(localMessageId);
      const remaining = messages().filter((message) => message.id !== localMessageId);
      setMessages(remaining);
      if (conversationId) {
        nextMessageLoadGeneration(conversationId);
        updateConversationPreview(conversationId, remaining);
      }
      discardedOutgoingMessageIds.delete(localMessageId);
    } catch (error) {
      discardedOutgoingMessageIds.delete(localMessageId);
      if (conversationId && isUiSessionEpochCurrent(sessionEpoch)) {
        await appStore.loadMessages(conversationId);
      }
      throw error;
    }
  },

  editMessage: async (messageId: string, newText: string) => {
    const convId = activeConversationId();
    if (!convId || messages().some((message) => message.id === messageId && (message.pending || message.failed || message.deliveryUnknown))) return;
    try {
      const mutationScope = requirePublishedMutationScope();
      await invoke("edit_message", {
        messageId,
        conversationId: convId,
        newText,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
    } catch (e) {
      console.error("edit failed:", e);
    }
  },

  deleteMessage: async (messageId: string) => {
    const convId = activeConversationId();
    if (!convId || messages().some((message) => message.id === messageId && (message.pending || message.failed || message.deliveryUnknown))) return;
    try {
      const mutationScope = requirePublishedMutationScope();
      await invoke("delete_message", {
        messageId,
        conversationId: convId,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
    } catch (e) {
      console.error("delete failed:", e);
    }
  },

  /** Notify peers that we are typing (debounced — at most once per 3s). */
  sendTyping: () => {
    const convId = activeConversationId();
    if (!convId) return;
    let mutationScope: AuthenticatedServerScope;
    try {
      mutationScope = requirePublishedMutationScope();
    } catch {
      return;
    }
    const now = Date.now();
    if (now - lastTypingSent < 3000) return;
    lastTypingSent = now;
    invoke("send_typing", {
      conversationId: convId,
      started: true,
      ...authenticatedMutationScopeArgs(mutationScope),
    }).catch(() => {});
  },

  /** Get display names of users currently typing in a conversation. */
  getTypingNames: (conversationId: string, allMessages: Message[]): string[] => {
    const set = typingUsers()[conversationId];
    if (!set || set.size === 0) return [];
    const names: string[] = [];
    for (const key of set) {
      const msg = allMessages.find((m) => m.senderKey === key && !m.isOwn);
      names.push(msg?.senderName ?? "Unknown author");
    }
    return names;
  },

  /** Toggle a reaction on a message. */
  toggleReaction: async (messageId: string, emoji: string) => {
    const convId = activeConversationId();
    const uid = userId();
    if (!convId || !uid || messages().some((message) =>
      message.id === messageId && (message.pending || message.failed || message.deliveryUnknown)
    )) return;

    // Check if we already reacted with this emoji
    const msgReactions = reactions()[messageId] ?? {};
    const emojiList = msgReactions[emoji] ?? [];
    const alreadyReacted = emojiList.some((r) => r.userId === uid);
    const add = !alreadyReacted;

    try {
      const mutationScope = requirePublishedMutationScope();
      await invoke("toggle_reaction", {
        messageId,
        conversationId: convId,
        emoji,
        userId: uid,
        add,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
    } catch (e) {
      console.error("reaction failed:", e);
    }
  },

  // ─── Friends & Presence ──────────────────────────────

  /** Request the full friend list from server. */
  requestFriendList: async () => {
    try {
      const mutationScope = requirePublishedMutationScope();
      await invoke("request_friend_list", authenticatedMutationScopeArgs(mutationScope));
    } catch (e) {
      console.error("requestFriendList failed:", e);
    }
  },

  /** Send a friend request to a user by their user_id. */
  /** Send a friend request. Returns "sent" | "already_pending" | "already_friends" | "error". */
  sendFriendRequest: async (targetUserId: string, message?: string): Promise<string> => {
    const sessionEpoch = captureUiSessionEpoch();
    if (!connected() || !friendDirectoryReady()) return "error";
    const mutationScope = requirePublishedMutationScope();
    // Local duplicate check — if already pending, don't even bother the server
    const existing = friendRequests().find(
      (r) => (r.outgoing && r.fromUserId === targetUserId) || (!r.outgoing && r.fromUserId === targetUserId),
    );
    if (existing) return "already_pending";
    const alreadyFriend = friends().some((f) => f.userId === targetUserId);
    if (alreadyFriend) return "already_friends";

    try {
      await invoke("send_friend_request", {
        targetUserId,
        message: message ?? null,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      // Optimistically add outgoing request so it appears in Pending immediately
      setFriendRequests((prev) => [
        ...prev,
        {
          requestId: `outgoing-${targetUserId}-${Date.now()}`,
          fromUserId: targetUserId,
          fromUsername: targetUserId.slice(0, 8),
          message,
          timestamp: Date.now() * 1_000_000,
          outgoing: true,
        },
      ]);
      // Also request the real list from server (will overwrite optimistic entry)
      await invoke("request_friend_list", authenticatedMutationScopeArgs(mutationScope));
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      return "sent";
    } catch (e) {
      rethrowIfStale(e);
      console.error("sendFriendRequest failed:", e);
      return "error";
    }
  },

  /** Accept or reject a friend request. */
  respondFriendRequest: async (requestId: string, accept: boolean) => {
    const sessionEpoch = captureUiSessionEpoch();
    if (!connected() || !friendDirectoryReady()) {
      throw new Error("friend directory is not ready for this server origin");
    }
    const mutationScope = requirePublishedMutationScope();
    try {
      await invoke("respond_friend_request", {
        requestId,
        accept,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      // Remove from pending list optimistically
      setFriendRequests((prev) => prev.filter((r) => r.requestId !== requestId));
    } catch (e) {
      rethrowIfStale(e);
      console.error("respondFriendRequest failed:", e);
      throw e;
    }
  },

  /** Remove a friend. */
  removeFriend: async (targetUserId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    if (!connected() || !friendDirectoryReady()) {
      throw new Error("friend directory is not ready for this server origin");
    }
    const mutationScope = requirePublishedMutationScope();
    try {
      await invoke("remove_friend", {
        userId: targetUserId,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      setFriends((prev) => prev.filter((f) => f.userId !== targetUserId));
    } catch (e) {
      rethrowIfStale(e);
      console.error("removeFriend failed:", e);
      throw e;
    }
  },

  /** Send presence status. 1=online, 2=offline, 3=away, 4=dnd */
  sendPresence: async (status: number) => {
    try {
      const mutationScope = requirePublishedMutationScope();
      await invoke("send_presence", {
        status,
        statusText: null,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
    } catch (e) {
      console.error("sendPresence failed:", e);
    }
  },

  /** Search for a user by username. */
  searchUser: async (username: string): Promise<{ userId: string; username: string; identityKey: string } | null> => {
    const sessionEpoch = captureUiSessionEpoch();
    if (!connected() || !friendDirectoryReady()) return null;
    try {
      const result = await invoke<{ user_id: string; username: string; identity_key: string }>(
        "search_user",
        { serverHttpUrl: serverHttpUrl(), username },
      );
      requireCurrentUiSession(sessionEpoch);
      return { userId: result.user_id, username: result.username, identityKey: result.identity_key };
    } catch (e) {
      rethrowIfStale(e);
      console.error("searchUser failed:", e);
      return null;
    }
  },

  /**
   * Create a DM conversation with a peer (by their user_id).
   *
   * When the caller is acting from an identity-bearing surface it must pass
   * the identity key shown to the user. Native code binds the server response
   * to that key before committing any conversation state. Keyless discovery
   * surfaces may omit it and retain the signed-directory fail-closed checks.
   */
  createDm: async (
    peerUserId: string,
    peerName?: string,
    expectedPeerIdentityKey?: string,
  ): Promise<string> => {
    const sessionEpoch = captureUiSessionEpoch();
    const ourId = userId();
    if (!ourId || !connected()) {
      throw new Error("Connect to the Veil server before creating an encrypted conversation");
    }
    const mutationScope = requirePublishedMutationScope();
    try {
      const convId = await invoke<string>("create_dm", {
        serverHttpUrl: serverHttpUrl(),
        ourUserId: ourId,
        peerUserId,
        expectedPeerIdentityKey: expectedPeerIdentityKey ?? null,
      });
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      // Add conversation to local list
      const exists = conversations().some((c) => c.id === convId);
      if (!exists) {
        setConversations((prev) => [
          ...prev,
          {
            id: convId,
            type: "dm" as const,
            name: peerName || peerUserId.slice(0, 8),
            serverOrigin: mutationScope.canonicalServerOrigin,
            peerUserId,
            peerKey: expectedPeerIdentityKey,
            unreadCount: 0,
          },
        ]);
      } else if (expectedPeerIdentityKey) {
        setConversations((prev) => prev.map((conversation) =>
          conversation.id === convId && conversation.type === "dm"
            ? {
              ...conversation,
              serverOrigin: mutationScope.canonicalServerOrigin,
              peerUserId,
              peerKey: expectedPeerIdentityKey,
            }
            : conversation,
        ));
      }
      return convId;
    } catch (e) {
      rethrowIfStale(e);
      console.error("create DM failed:", e);
      throw e;
    }
  },

  // ─── PIN Lock ───────────────────────────────────────

  /** Set a PIN code for app lock. */
  setPin: async (pin: string, currentPin?: string) => {
    await invoke("set_pin", { pin, currentPin: currentPin ?? null });
    setPinConfigured(true);
  },

  clearPin: async (currentPin: string) => {
    await invoke("clear_pin", { currentPin });
    setPinConfigured(false);
  },

  /** Verify PIN and unlock. */
  verifyPin: async (pin: string, hello = false): Promise<boolean> => {
    const unlockAttemptEpoch = captureUiSessionEpoch();
    const ok = hello ? await invoke<boolean>("unlock_hello") : await invoke<boolean>("verify_pin", { pin });
    if (ok) {
      // Native PIN verification has already initialized the identity and
      // SQLCipher database atomically. It also replaces the native VeilClient,
      // so renderer transport state from a hot reload must never be trusted.
      cancelReconnectTimer(true);
      setConnected(false);
      setReconnecting(false);
      setUserId(null);
      const key = await invoke<string>("get_identity_key");
      if (!activateUiSession(unlockAttemptEpoch)) return false;
      setIdentity(key);
      await appStore.notifyMessagingStateReset();
      await appStore.refreshPendingNodeAccessPass().catch(() => null);
      const unlockedEpoch = captureUiSessionEpoch();
      setTimeout(async () => {
        if (!isUiSessionEpochCurrent(unlockedEpoch)) return;
        if (pendingNodeAccessPass()) {
          setScreen("onboarding");
          return;
        }
        await appStore.loadConversations();
        if (!isUiSessionEpochCurrent(unlockedEpoch)) return;
        appStore.startAutoLock();
        // Always reconcile transport state: verify_pin created a fresh native
        // client even when a stale Solid signal claimed the old socket was live.
        // ensureConnected coalesces with the chat-screen reconnect effect.
        appStore.ensureConnected();
        // The native authenticated-connect transaction rebuilds the exact
        // origin-scoped RAM index after offline sync. Do not race it with a
        // second renderer-owned rebuild while the binding is still changing.
      }, 1500);
    }
    return ok;
  },

  /** Check if a PIN is configured. */
  hasPin: async (): Promise<boolean> => {
    const configured = await invoke<boolean>("has_pin");
    setPinConfigured(configured);
    return configured;
  },

  /** Lock the native session, not just the WebView. */
  lock: async () => {
    if (!pinConfigured()) return;
    // Clear the DOM and invalidate every in-flight renderer task before the
    // first asynchronous boundary. The native command is the key/DB boundary.
    clearSensitiveUi();
    const lockedEpoch = captureUiSessionEpoch();

    try {
      await invoke("lock_app");
    } catch (e) {
      console.error("native lock failed:", e);
      // A stale renderer PIN cache is the one recoverable failure: native
      // lock_app checks PIN existence before destroying any state. Rebuild a
      // minimal UI from native/SQLCipher instead of resurrecting old arrays.
      try {
        const stillConfigured = await invoke<boolean>("has_pin");
        setPinConfigured(stillConfigured);
        if (!stillConfigured) {
          const key = await invoke<string>("get_identity_key");
          if (!activateUiSession(lockedEpoch)) return;
          setIdentity(key);
          setScreen("chat");
          await appStore.loadConversations();
          appStore.connectToServer().catch((error) =>
            console.warn("secure reconnect after cancelled lock failed:", error),
          );
        }
      } catch {
        // Unknown native failure stays fail-closed on the lock screen.
      }
    }
  },

  /** Remove the active account from this device and return to onboarding. */
  signOut: async () => {
    await invoke("sign_out");
    clearSensitiveUi();
    const clearedEpoch = captureUiSessionEpoch();
    if (!activateUiSession(clearedEpoch)) {
      throw new StaleUiSessionError();
    }
    setPinConfigured(false);
    setScreen("onboarding");
  },

  /**
   * Remove the current identity while preserving only the exact native
   * enrollment pass the user is presently confirming on onboarding.
   */
  signOutForPendingNodeAccessPass: async (
    expectedPendingFlowId: string,
  ): Promise<void> => {
    const flowId = requirePendingEnrollmentAccountSwitch(
      screen(),
      pendingNodeAccessPass(),
      expectedPendingFlowId,
      connected(),
    );
    await invoke("sign_out_for_node_access_pass", {
      expectedPendingFlowId: flowId,
    });

    clearSensitiveUi();
    const clearedEpoch = captureUiSessionEpoch();
    if (!activateUiSession(clearedEpoch)) {
      throw new StaleUiSessionError();
    }
    setPinConfigured(false);
    setScreen("onboarding");

    // clearSensitiveUi intentionally drops every renderer-held capability.
    // Rehydrate only the safe native view, then require the same flow we
    // authorized before allowing onboarding to continue.
    const restored = await appStore.refreshPendingNodeAccessPass();
    if (!restored || restored.flowId !== flowId) {
      throw new Error(
        "native account switch did not preserve the expected Node Access Pass",
      );
    }
  },

  /** Re-open the keychain identity and publish a fresh renderer session. */
  resumeStoredIdentity: async (): Promise<void> => {
    if (await appStore.hasPin()) {
      setScreen("locked");
      return;
    }

    const dormantEpoch = captureUiSessionEpoch();
    const key = await invoke<string>("init_from_seed");
    if (uiSessionActive) {
      requireCurrentUiSession(dormantEpoch);
    } else if (!activateUiSession(dormantEpoch)) {
      throw new StaleUiSessionError();
    }

    setIdentity(key);
    await appStore.notifyMessagingStateReset();
    setScreen("chat");
    await appStore.loadConversations();
    await appStore.connectToServer().catch((error) => {
      if (!(error instanceof StaleUiSessionError)) {
        console.warn("secure connect after identity resume failed:", error);
      }
    });
  },

  /** Start auto-lock timer using the native persisted inactivity period. */
  startAutoLock: () => {
    if (autoLockTimer) clearInterval(autoLockTimer);
    autoLockTimer = setInterval(async () => {
      const sessionEpoch = captureUiSessionEpoch();
      if (!isUiSessionEpochCurrent(sessionEpoch)) return;
      if (!pinConfigured()) return;
      try {
        const idle = await invoke<number>("idle_seconds");
        if (!isUiSessionEpochCurrent(sessionEpoch)) return;
        if (idle >= autoLockSeconds()) {
          await appStore.lock();
        }
      } catch (error) {
        if (isUiSessionEpochCurrent(sessionEpoch)) {
          console.warn("idle timer check failed:", error);
        }
      }
    }, 10_000); // check every 10s
  },

  loadAutoLockSetting: async (): Promise<number> => {
    const seconds = await invoke<number>("get_auto_lock_seconds");
    setAutoLockSeconds(seconds);
    return seconds;
  },

  setAutoLockMinutes: async (minutes: number): Promise<void> => {
    const seconds = minutes * 60;
    await invoke("set_auto_lock_seconds", { seconds });
    setAutoLockSeconds(seconds);
  },

  /** Touch activity (called on user interaction). */
  touchActivity: () => {
    const now = Date.now();
    if (now - lastActivityTouch < 1000) return;
    lastActivityTouch = now;
    invoke("touch_activity").catch(() => {});
  },

  /** Load persisted conversations from the encrypted DB. */
  loadConversations: async () => {
    const sessionEpoch = captureUiSessionEpoch();
    try {
      const directory = await readConversationDirectory();
      requireCurrentUiSession(sessionEpoch);
      setConversations(directory.chats);
      if (unreadRevision === directory.revision) setRoomUnread(directory.unread);
    } catch (e) {
      if (e instanceof StaleUiSessionError) return;
      console.error("loadConversations failed:", e);
    }
  },

  hasOlderMessages,

  async loadEarlierMessages(conversationId: string) {
    const scope = requirePublishedMutationScope();
    const epoch = captureUiSessionEpoch();
    const first = messages().find(row => row.conversationId === conversationId);
    if (!first) return;
    const generation = messageLoadGenerations.get(conversationId);
    const response = await invoke<unknown>("get_messages", { conversationId, beforeMessageId: first.id });
    requireCurrentMutationScope(epoch, scope);
    if (generation !== messageLoadGenerations.get(conversationId) || activeConversationId() !== conversationId) return;
    const page = validatedStoredMessages(response, conversationId, scope.canonicalServerOrigin);
    const known = new Set(messages().map(row => row.id));
    const earlier = rendererMessagesFromStored(page).filter(row => !known.has(row.id));
    extendedHistories.add(conversationId);
    setHasOlderMessages(prev => ({ ...prev, [conversationId]: page.length === 200 && earlier.length > 0 }));
    setMessages(prev => [...earlier, ...prev]);
  },

  /** Load persisted messages for a conversation. */
  loadMessages: async (conversationId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const expectedScope = authenticatedServerScope();
    if (!expectedScope) return;
    const generation = nextMessageLoadGeneration(conversationId);
    try {
      const response = await invoke<unknown>(
        "get_messages",
        { conversationId },
      );
      requireCurrentUiSession(sessionEpoch);
      if (!authenticatedScopesEqual(authenticatedServerScope(), expectedScope)) {
        throw new StaleUiSessionError();
      }
      if (messageLoadGenerations.get(conversationId) !== generation) return;
      const msgs = validatedStoredMessages(
        response,
        conversationId,
        expectedScope.canonicalServerOrigin,
      );
      const latest = rendererMessagesFromStored(msgs);
      const previous = messages().filter(row => row.conversationId === conversationId);
      const overlap = extendedHistories.has(conversationId) && latest.length === 200
        ? previous.findIndex(row => row.id === latest[0].id) : -1;
      if (overlap < 0) {
        extendedHistories.delete(conversationId);
        setHasOlderMessages(prev => ({ ...prev, [conversationId]: msgs.length === 200 }));
      }
      publishConversationMessages(conversationId, overlap > 0 ? [...previous.slice(0, overlap), ...latest] : latest);
    } catch (e) {
      if (e instanceof StaleUiSessionError) return;
      if (messageLoadGenerations.get(conversationId) !== generation) return;
      console.error("loadMessages failed:", e);
    }
  },

  /**
   * Publish a bounded SQLCipher history window containing one exact search
   * hit. The caller receives authoritative route metadata so a Room can never
   * be mistaken for a direct conversation by UUID alone.
   */
  loadSearchResultContext: async (
    messageId: string,
    conversationId: string,
  ): Promise<Pick<SearchResultContextDto, "conversationType" | "serverId">> => {
    const sessionEpoch = captureUiSessionEpoch();
    const expectedScope = authenticatedServerScope();
    if (!expectedScope) {
      throw new Error("search result has no authenticated origin context");
    }
    const generation = nextMessageLoadGeneration(conversationId);
    try {
      const response = await invoke<unknown>("get_search_result_context", {
        messageId,
        conversationId,
      });
      requireCurrentUiSession(sessionEpoch);
      if (!authenticatedScopesEqual(authenticatedServerScope(), expectedScope)) {
        throw new StaleUiSessionError();
      }
      if (messageLoadGenerations.get(conversationId) !== generation) {
        throw new StaleUiSessionError();
      }
      const context = validatedSearchResultContext(
        response,
        messageId,
        conversationId,
        expectedScope.canonicalServerOrigin,
      );
      publishConversationMessages(
        conversationId,
        rendererMessagesFromStored(context.messages),
      );
      return {
        conversationType: context.conversationType,
        serverId: context.serverId,
      };
    } catch (error) {
      if (messageLoadGenerations.get(conversationId) !== generation) {
        throw new StaleUiSessionError();
      }
      throw error;
    }
  },

  /** Upload X3DH prekeys to the server (call after identity init). */
  uploadPrekeys: async () => {
    try {
      await invoke("upload_prekeys", { serverHttpUrl: serverHttpUrl() });
    } catch (e) {
      console.error("uploadPrekeys failed:", e);
      throw e;
    }
  },

  // ─── Groups ─────────────────────────────────────────

  /** Create a group only after the server confirms its authenticated roster. */
  createGroup: async (
    name: string,
    members: Pick<GroupMember, "userId" | "identityKey" | "username">[],
  ): Promise<string | null> => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid || !connected()) {
      throw new Error("Connect to the Veil server before creating an encrypted group");
    }
    try {
      const scope = requirePublishedMutationScope();
      const convId = await invoke<string>("create_group", {
        serverHttpUrl: serverHttpUrl(), userId: uid, name,
        members: members.map(({ userId, identityKey, username }) => ({userId, identityKey, username})),
        expectedBinding: authenticatedMutationScopeArgs(scope),
      });
      requireCurrentMutationScope(sessionEpoch, scope);
      try {
        await appStore.refreshConversationCryptoDiagnostics();
      } catch (diagnosticError) {
        rethrowIfStale(diagnosticError);
        console.warn("created group diagnostic refresh failed:", diagnosticError);
      }
      requireCurrentUiSession(sessionEpoch);
      setConversations((prev) => prev.some((conversation) => conversation.id === convId)
        ? prev
        : [...prev, { id: convId, type: "group" as const, name, unreadCount: 0 }]);
      return convId;
    } catch (e) {
      rethrowIfStale(e);
      console.error("createGroup failed:", e);
      throw e;
    }
  },

  /** Get group members from the server. */
  getGroupMembers: async (groupId: string): Promise<GroupMember[]> => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return [];
    const mutationScope = requirePublishedMutationScope();
    try {
      const members = await invoke<Array<{
        user_id: string;
        identity_key: string;
        username: string;
        role: number;
        joined_at: string;
      }>>("get_group_members", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
        groupId,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      return members.map((m) => ({
        userId: m.user_id,
        identityKey: m.identity_key,
        username: m.username,
        role: m.role,
        joinedAt: m.joined_at,
      }));
    } catch (e) {
      rethrowIfStale(e);
      console.error("getGroupMembers failed:", e);
      throw e;
    }
  },

  // ─── Servers / Channels / Roles / Invites ────────

  selectServer: (serverId: string | null, autoSelect = true) => {
    if (!acceptsSensitiveEvent()) return;
    setActiveServerId(serverId);
    if (serverId) {
      // Auto-select first text channel of the server, if any
      const chans = channelsByServer()[serverId] ?? [];
      if (!autoSelect) {
        setActiveChannelId(null);
        setActiveConversationId(null);
        if (chans.length === 0) appStore.loadChannels(serverId);
        return;
      }
      const firstText = chans.find((c) => c.channelType === 0);
      if (firstText) {
        appStore.selectChannel(firstText.id);
      } else {
        setActiveChannelId(null);
        setActiveConversationId(null);
      }
      // Lazy load channels if missing
      if (chans.length === 0) appStore.loadChannels(serverId);
    } else {
      setActiveChannelId(null);
      setActiveConversationId(null);
    }
  },

  selectChannel: (channelId: string | null) => {
    if (!acceptsSensitiveEvent()) return;
    setActiveChannelId(channelId);
    if (!channelId) {
      setActiveConversationId(null);
      return;
    }
    // Bind the channel's underlying conversation so the active chat renders it.
    const sid = activeServerId();
    if (!sid) return;
    const ch = (channelsByServer()[sid] ?? []).find((c) => c.id === channelId);
    if (ch?.conversationId) {
      const convId = ch.conversationId;
      setActiveConversationId(convId);
      if (activeConversationIsVisible(convId)) void appStore.markConversationRead(convId);
      let mutationScope: AuthenticatedServerScope | null = null;
      try {
        mutationScope = requirePublishedMutationScope();
      } catch {
        // The local conversation may remain readable while reconnecting, but
        // no channel/Sender-Key mutation belongs to an unpublished binding.
      }
      // Mark this conversation as a channel — outgoing messages will be encrypted
      // with sender keys; hydrate any persisted sender-key state from the local DB.
      if (mutationScope) {
        const scopeArgs = authenticatedMutationScopeArgs(mutationScope);
        // A fresh channel has no local crypto classification yet. Marking and
        // hydration are strict prerequisites for roster installation; running
        // all three IPC calls concurrently made the first distribution race
        // the classification and fail closed until the user reopened it.
        void (async () => {
          try {
            await invoke("mark_channel_conversation", {
              conversationId: convId,
              ...scopeArgs,
            });
            await invoke("hydrate_channel_sender_keys", {
              conversationId: convId,
              ...scopeArgs,
            });
            await appStore.distributeSenderKey(convId);
          } catch (error) {
            if (!(error instanceof StaleUiSessionError)) {
              console.warn("channel encryption preparation failed:", error);
            }
          }
        })();
      }
      appStore.loadMessages(convId).catch(() => {});
    } else {
      setActiveConversationId(null);
    }
  },

  loadNetworkProfile: async (
    targetUserId: string,
    expectedIdentityKey: string,
  ): Promise<NetworkProfileView> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    const requesterUserId = userId();
    if (!requesterUserId || requesterUserId !== mutationScope.userId) {
      throw new Error("profile request has no current authenticated account");
    }
    const profile = await invoke<unknown>("get_network_profile", {
      serverHttpUrl: serverHttpUrl(),
      userId: requesterUserId,
      targetUserId,
      expectedIdentityKey,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    return validatedNetworkProfileView(
      profile,
      mutationScope,
      targetUserId,
      expectedIdentityKey,
    );
  },

  loadCachedNetworkProfile: async (
    targetUserId: string,
    expectedIdentityKey: string,
    expectedServerOrigin: string,
  ): Promise<NetworkProfileView | null> => {
    const sessionEpoch = captureUiSessionEpoch();
    const requesterUserId = userId();
    const requesterIdentityKey = identity()?.trim().toLowerCase();
    const parsedOrigin = new URL(expectedServerOrigin);
    if (
      !requesterUserId
      || !requesterIdentityKey
      || !/^[0-9a-f]{64}$/.test(requesterIdentityKey)
      || !/^[0-9a-f]{64}$/.test(expectedIdentityKey)
      || parsedOrigin.pathname !== "/"
      || parsedOrigin.search
      || parsedOrigin.hash
      || canonicalServerOriginFromHttpUrl(expectedServerOrigin) !== expectedServerOrigin
    ) {
      throw new Error("cached profile request has no exact authenticated locator");
    }
    const profile = await invoke<unknown>("get_cached_network_profile", {
      userId: requesterUserId,
      targetUserId,
      expectedIdentityKey,
      expectedServerOrigin,
    });
    requireCurrentUiSession(sessionEpoch);
    if (
      userId() !== requesterUserId
      || identity()?.trim().toLowerCase() !== requesterIdentityKey
    ) {
      throw new StaleUiSessionError();
    }
    if (profile === null) return null;
    return validatedNetworkProfileView(
      profile,
      { canonicalServerOrigin: expectedServerOrigin },
      targetUserId,
      expectedIdentityKey,
    );
  },

  loadCachedIdentityVerification: async (
    targetUserId: string,
    expectedIdentityKey: string,
    expectedServerOrigin: string,
  ): Promise<CachedIdentityProofView> => {
    const sessionEpoch = captureUiSessionEpoch();
    const currentIdentityKey = identity()?.trim().toLowerCase();
    const parsedOrigin = new URL(expectedServerOrigin);
    if (
      !currentIdentityKey
      || !/^[0-9a-f]{64}$/.test(currentIdentityKey)
      || !/^[0-9a-f]{64}$/.test(expectedIdentityKey)
      || parsedOrigin.pathname !== "/"
      || parsedOrigin.search
      || parsedOrigin.hash
      || canonicalServerOriginFromHttpUrl(expectedServerOrigin) !== expectedServerOrigin
    ) {
      throw new Error("cached identity proof request has no exact unlocked locator");
    }
    const verification = await invoke<unknown>("get_cached_identity_verification", {
      targetUserId,
      expectedIdentityKey,
      expectedServerOrigin,
    });
    requireCurrentUiSession(sessionEpoch);
    if (identity()?.trim().toLowerCase() !== currentIdentityKey) {
      throw new StaleUiSessionError();
    }
    return validatedCachedIdentityProofView(
      verification,
      expectedServerOrigin,
      targetUserId,
      expectedIdentityKey,
    );
  },

  updateNetworkProfile: async (
    expectedVersion: string,
    displayName: string | null,
    about: string,
  ): Promise<NetworkProfileView> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    const currentUserId = userId();
    const currentIdentityKey = identity()?.trim().toLowerCase();
    if (
      !currentUserId
      || currentUserId !== mutationScope.userId
      || !currentIdentityKey
      || !/^[0-9a-f]{64}$/.test(currentIdentityKey)
    ) {
      throw new Error("profile update has no current authenticated identity");
    }
    const profile = await invoke<unknown>("update_network_profile", {
      serverHttpUrl: serverHttpUrl(),
      userId: currentUserId,
      expectedVersion,
      displayName,
      about,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    return validatedNetworkProfileView(
      profile,
      mutationScope,
      currentUserId,
      currentIdentityKey,
    );
  },

  updateProfileAvatar: async (expectedVersion: string): Promise<NetworkProfileView | null> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    const currentUserId = userId();
    const currentIdentityKey = identity()?.trim().toLowerCase();
    if (!currentUserId || !currentIdentityKey || !/^[0-9a-f]{64}$/.test(currentIdentityKey)) {
      throw new Error("avatar update has no current authenticated identity");
    }
    const profile = await invoke<unknown>("update_profile_avatar", {
      serverHttpUrl: serverHttpUrl(), userId: currentUserId, expectedVersion,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    if (profile === null) return null;
    return validatedNetworkProfileView(profile, mutationScope, currentUserId, currentIdentityKey);
  },

  removeProfileAvatar: async (expectedVersion: string): Promise<NetworkProfileView> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    const currentUserId = userId();
    const currentIdentityKey = identity()?.trim().toLowerCase();
    if (!currentUserId || !currentIdentityKey || !/^[0-9a-f]{64}$/.test(currentIdentityKey)) {
      throw new Error("avatar removal has no current authenticated identity");
    }
    const profile = await invoke<unknown>("remove_profile_avatar", {
      serverHttpUrl: serverHttpUrl(), userId: currentUserId, expectedVersion,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    return validatedNetworkProfileView(profile, mutationScope, currentUserId, currentIdentityKey);
  },

  loadIdentityVerification: async (
    targetUserId: string,
    expectedIdentityKey: string,
  ): Promise<IdentityVerificationView> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    const requesterUserId = userId();
    if (!requesterUserId || requesterUserId !== mutationScope.userId) {
      throw new Error("identity verification has no current authenticated account");
    }
    const verification = await invoke<unknown>("get_identity_verification", {
      userId: requesterUserId,
      targetUserId,
      expectedIdentityKey,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    return validatedIdentityVerificationView(
      verification,
      mutationScope,
      targetUserId,
      expectedIdentityKey,
    );
  },

  confirmIdentityVerification: async (
    targetUserId: string,
    expectedIdentityKey: string,
    expectedFingerprintHex: string,
  ): Promise<IdentityVerificationView> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    const requesterUserId = userId();
    if (!requesterUserId || requesterUserId !== mutationScope.userId) {
      throw new Error("identity verification has no current authenticated account");
    }
    const verification = await invoke<unknown>("confirm_identity_verification", {
      userId: requesterUserId,
      targetUserId,
      expectedIdentityKey,
      expectedFingerprintHex,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    return validatedIdentityVerificationView(
      verification,
      mutationScope,
      targetUserId,
      expectedIdentityKey,
    );
  },

  /** Load server rows only from the currently authenticated REST namespace. */
  loadServers: async (): Promise<boolean> => {
    const sessionEpoch = captureUiSessionEpoch();
    // The v1 desktop cache has bare UUID keys and no server origin. It stays
    // disabled until an origin-scoped schema can make collisions impossible.
    const uid = userId();
    if (!uid) return false;
    try {
      const fresh = await invoke<Array<any>>("list_servers", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
      });
      requireCurrentUiSession(sessionEpoch);
      setServers(fresh.map(serverFromJSON));
      void locateUnreadRooms();
      // Member-only directories carry the server-pinned identity/signing-key
      // bindings needed to verify authenticated Sender Key distributions.
      await Promise.allSettled(
        fresh.map((server: any) => appStore.loadServerMembers(server.id)),
      );
      requireCurrentUiSession(sessionEpoch);
      return true;
    } catch (e) {
      if (e instanceof StaleUiSessionError) return false;
      console.error("list_servers failed:", e);
      return false;
    }
  },

  loadChannels: async (serverId: string, autoSelectFirst = true, discovery = false): Promise<boolean> => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return false;
    try {
      const mutationScope = requirePublishedMutationScope();
      const fresh = await invoke<Array<any>>("list_channels", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
        serverId,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      if (fresh.some(row => row.server_id !== serverId)) throw Error("room belongs to another Space");
      // Do not overwrite a newer foreground fetch with background discovery.
      if (discovery && (channelsByServer()[serverId] || activeServerId() === serverId
        || !servers().some(s => s.id === serverId))) return false;
      const before = activeServerId() === serverId ? activeChannelId() : null;
      setChannelsByServer((prev) => ({ ...prev, [serverId]: fresh.map(channelFromJSON) }));
      if (before && !fresh.some(room => room.id === before)) {
        setActiveChannelId(null);
        return true;
      }
      // If active server but no active channel, pick first text channel
      if (autoSelectFirst && activeServerId() === serverId && !activeChannelId()) {
        const firstText = fresh.find((c) => (c.channel_type ?? 0) === 0);
        if (firstText) appStore.selectChannel(firstText.id);
      }
      return true;
    } catch (e) {
      if (e instanceof StaleUiSessionError) return false;
      console.error("list_channels failed:", e);
      return false;
    }
  },

  loadServerMembers: async (serverId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    try {
      const mutationScope = requirePublishedMutationScope();
      const fresh = await invoke<Array<any>>("list_server_members", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
        serverId,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      const mapped = fresh.map(row => memberFromJSON(row, serverId));
      setServerMembers((prev) => ({ ...prev, [serverId]: mapped }));
      // If we're viewing a channel of this server, push our sender key to the freshly
      // known members. (Idempotent: noop for already-up-to-date peers, refresh on change.)
      if (activeServerId() === serverId) {
        const convId = activeConversationId();
        if (convId) {
          appStore.distributeSenderKey(convId).catch((e) =>
            console.warn("distribute_sender_key failed:", e),
          );
        }
      }
    } catch (e) {
      if (e instanceof StaleUiSessionError) return;
      console.error("list_server_members failed:", e);
    }
  },

  /** Distribute a sender key using the native authenticated member directory. */
  distributeSenderKey: async (conversationId: string): Promise<void> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    const flightKey = `${mutationScope.canonicalServerOrigin}\n${mutationScope.bindingGeneration}\n${conversationId}`;
    const existingFlight = senderKeyDistributionFlights.get(flightKey);
    if (existingFlight) return existingFlight;

    const flight = (async () => {
      const selfUserId = userId();
      if (!selfUserId) throw new Error("sender-key distribution requires an authenticated user");
      setSenderKeyStatus((previous) => ({ ...previous, [conversationId]: "checking" }));
      try {
        await invoke<number>("distribute_sender_key", {
          conversationId,
          serverHttpUrl: serverHttpUrl(),
          userId: selfUserId,
          ...authenticatedMutationScopeArgs(mutationScope),
        });
        requireCurrentMutationScope(sessionEpoch, mutationScope);
        let status = await appStore.refreshSenderKeyStatus(conversationId);
        requireCurrentMutationScope(sessionEpoch, mutationScope);

        // Distribution fan-out completes before every recipient ACK arrives.
        // Keep the original Send action pending for a short bounded window so a
        // normal online group does not make the user click Send twice. No message
        // is persisted or transmitted until native reports the generation ready.
        const deadline = Date.now() + 8_000;
        while (status === "checking" || status === "pending") {
          if (Date.now() >= deadline) {
            throw new Error(
              "Sender-key acknowledgement is still pending; your draft was kept and sending remains blocked",
            );
          }
          await new Promise<void>((resolve) => setTimeout(resolve, 250));
          requireCurrentMutationScope(sessionEpoch, mutationScope);
          status = await appStore.refreshSenderKeyStatus(conversationId);
          requireCurrentMutationScope(sessionEpoch, mutationScope);
        }
        if (status !== "ready") {
          throw new Error("Sender-key distribution failed; sending remains blocked");
        }
      } catch (error) {
        requireCurrentMutationScope(sessionEpoch, mutationScope);
        try {
          // Whatever native reports after the failed distribution attempt is
          // authoritative. In particular, a final ACK may have made it ready
          // between the command error and this refresh.
          const refreshed = await appStore.refreshSenderKeyStatus(conversationId);
          requireCurrentMutationScope(sessionEpoch, mutationScope);
          if (refreshed === "checking") {
            setSenderKeyStatus((previous) => ({ ...previous, [conversationId]: "error" }));
          }
        } catch (refreshError) {
          rethrowIfStale(refreshError);
          setSenderKeyStatus((previous) => ({ ...previous, [conversationId]: "error" }));
        }
        throw error;
      }
    })();
    senderKeyDistributionFlights.set(flightKey, flight);
    try {
      await flight;
    } finally {
      if (senderKeyDistributionFlights.get(flightKey) === flight) {
        senderKeyDistributionFlights.delete(flightKey);
      }
    }
  },

  refreshSenderKeyStatus: async (conversationId: string): Promise<SenderKeyStatus> => {
    const sessionEpoch = captureUiSessionEpoch();
    const mutationScope = requirePublishedMutationScope();
    const status = await invoke<SenderKeyStatus>("sender_key_distribution_status", {
      conversationId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    const normalized: SenderKeyStatus = ["checking", "pending", "ready", "error"].includes(status)
      ? status
      : "error";
    setSenderKeyStatus((previous) => ({ ...previous, [conversationId]: normalized }));
    return normalized;
  },

  loadServerRoles: async (serverId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    try {
      const fresh = await invoke<Array<any>>("list_roles", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
        serverId,
      });
      requireCurrentUiSession(sessionEpoch);
      if (fresh.some(row => row.server_id !== serverId)) throw Error("role belongs to another Space");
      setServerRoles((prev) => ({ ...prev, [serverId]: fresh.map(roleFromJSON) }));
    } catch (e) {
      if (e instanceof StaleUiSessionError) return;
      console.error("list_roles failed:", e);
    }
  },

  createServer: async (name: string): Promise<Server | null> => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid || !name.trim()) return null;
    try {
      const s = await invoke<any>("create_server", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
        name: name.trim(),
      });
      requireCurrentUiSession(sessionEpoch);
      const created = serverFromJSON(s);
      setServers((prev) => [...prev, created]);
      return created;
    } catch (e) {
      rethrowIfStale(e);
      console.error("create_server failed:", e);
      throw e;
    }
  },

  deleteServer: async (serverId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    try {
      await invoke("delete_server", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
        serverId,
      });
      requireCurrentUiSession(sessionEpoch);
      setServers((prev) => prev.filter((s) => s.id !== serverId));
      setChannelsByServer((prev) => {
        const c = { ...prev };
        delete c[serverId];
        return c;
      });
      if (activeServerId() === serverId) {
        setActiveServerId(null);
        setActiveChannelId(null);
      }
    } catch (e) {
      rethrowIfStale(e);
      console.error("delete_server failed:", e);
      throw e;
    }
  },

  leaveServer: async (serverId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    try {
      await invoke("leave_server", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
        serverId,
      });
      requireCurrentUiSession(sessionEpoch);
      setServers((prev) => prev.filter((s) => s.id !== serverId));
      if (activeServerId() === serverId) {
        setActiveServerId(null);
        setActiveChannelId(null);
      }
    } catch (e) {
      rethrowIfStale(e);
      console.error("leave_server failed:", e);
      throw e;
    }
  },

  createChannel: async (
    serverId: string,
    name: string,
    channelType: number,
    categoryId?: string,
    topic?: string,
  ): Promise<Channel | null> => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return null;
    try {
      const c = await invoke<any>("create_channel", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
        serverId,
        name,
        channelType,
        categoryId: categoryId ?? null,
        topic: topic ?? null,
      });
      requireCurrentUiSession(sessionEpoch);
      const ch = channelFromJSON(c);
      setChannelsByServer((prev) => ({
        ...prev,
        [serverId]: [...(prev[serverId] ?? []), ch],
      }));
      return ch;
    } catch (e) {
      rethrowIfStale(e);
      console.error("create_channel failed:", e);
      throw e;
    }
  },

  deleteChannel: async (serverId: string, channelId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    try {
      await invoke("delete_channel", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
        channelId,
      });
      requireCurrentUiSession(sessionEpoch);
      setChannelsByServer((prev) => ({
        ...prev,
        [serverId]: (prev[serverId] ?? []).filter((c) => c.id !== channelId),
      }));
      if (activeChannelId() === channelId) setActiveChannelId(null);
    } catch (e) {
      rethrowIfStale(e);
      console.error("delete_channel failed:", e);
      throw e;
    }
  },

  createInvite: async (
    serverId: string,
    maxUses: number,
    expiresInSecs: number,
  ): Promise<CreatedVeilLink | null> => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return null;
    const mutationScope = requirePublishedMutationScope();
    try {
      const inv = await invoke<CreatedVeilLink>("create_invite", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
        serverId,
        options: { maxUses, expiresInSecs },
        ...authenticatedMutationScopeArgs(mutationScope),
      });
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      return inv;
    } catch (e) {
      rethrowIfStale(e);
      console.error("create_invite failed:", e);
      throw e;
    }
  },

  stageNodeAccessPassFromClipboard: async (): Promise<PendingNodeAccessPass> => {
    const value = await invoke<unknown>("stage_node_access_pass_from_clipboard");
    const pending = pendingNodeAccessPassFromJSON(value);
    if (!pending) {
      setPendingNodeAccessPass(null);
      throw new Error("native Node Access Pass view is invalid");
    }
    if (!connected()) {
      const endpoints = nodeAccessEndpointsFromOrigin(pending.canonicalOrigin);
      setServerEndpoints(endpoints.ws, endpoints.http);
    }
    setPendingNodeAccessPass(pending);
    return pending;
  },

  refreshPendingNodeAccessPass: async (): Promise<PendingNodeAccessPass | null> => {
    const value = await invoke<unknown>("get_pending_node_access_pass");
    const pending = value === null ? null : pendingNodeAccessPassFromJSON(value);
    if (value !== null && !pending) {
      setPendingNodeAccessPass(null);
      throw new Error("native pending Node Access Pass state is invalid");
    }
    if (pending && !connected()) {
      const endpoints = nodeAccessEndpointsFromOrigin(pending.canonicalOrigin);
      setServerEndpoints(endpoints.ws, endpoints.http);
    }
    setPendingNodeAccessPass(pending);
    return pending;
  },

  cancelPendingNodeAccessPass: async (expectedPendingFlowId: string): Promise<boolean> => {
    if (!/^[0-9a-f]{64}$/.test(expectedPendingFlowId)) {
      throw new Error("pending Node Access Pass flow id is invalid");
    }
    const cleared = await invoke<boolean>("cancel_pending_node_access_pass", {
      expectedPendingFlowId,
    });
    if (cleared && pendingNodeAccessPass()?.flowId === expectedPendingFlowId) {
      setPendingNodeAccessPass(null);
    }
    return cleared;
  },

  refreshPendingVeilLink: async (): Promise<PendingVeilLink | null> => {
    const value = await invoke<unknown>("get_pending_veil_link");
    const pending = value === null ? null : pendingVeilLinkFromJSON(value);
    if (value !== null && !pending) {
      setPendingVeilLink(null);
      throw new Error("native pending Veil Link state is invalid");
    }
    setPendingVeilLink(pending);
    return pending;
  },

  cancelPendingVeilLink: async (expectedPendingFlowId: string): Promise<boolean> => {
    if (!/^[0-9a-f]{64}$/.test(expectedPendingFlowId)) {
      throw new Error("pending Veil Link flow id is invalid");
    }
    const cleared = await invoke<boolean>("cancel_pending_veil_link", { expectedPendingFlowId });
    if (cleared && pendingVeilLink()?.flowId === expectedPendingFlowId) {
      setPendingVeilLink(null);
    }
    return cleared;
  },

  previewInvite: async (expectedPendingFlowId: string): Promise<any> => {
    if (!/^[0-9a-f]{64}$/.test(expectedPendingFlowId)) {
      throw new Error("pending Veil Link flow id is invalid");
    }
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) throw new Error("No authenticated account for this Veil Node");
    const mutationScope = requirePublishedMutationScope();
    const preview = await invoke("preview_invite", {
      userId: uid,
      expectedPendingFlowId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    return preview;
  },

  useInvite: async (expectedPendingFlowId: string): Promise<Server | null> => {
    if (!/^[0-9a-f]{64}$/.test(expectedPendingFlowId)) {
      throw new Error("pending Veil Link flow id is invalid");
    }
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return null;
    const mutationScope = requirePublishedMutationScope();
    try {
      const s = await invoke<any>("use_invite", {
        userId: uid,
        expectedPendingFlowId,
        ...authenticatedMutationScopeArgs(mutationScope),
      });
      requireCurrentMutationScope(sessionEpoch, mutationScope);
      const joined = serverFromJSON(s);
      setServers((prev) => {
        if (prev.some((p) => p.id === joined.id)) return prev;
        return [...prev, joined];
      });
      if (pendingVeilLink()?.flowId === expectedPendingFlowId) {
        setPendingVeilLink(null);
      }
      return joined;
    } catch (e) {
      rethrowIfStale(e);
      console.error("use_invite failed:", e);
      throw e;
    }
  },

  // ─── Server settings overlay ─────────────────────

  openServerSettings: (serverId: string) => {
    if (!acceptsSensitiveEvent()) return;
    setServerSettingsSection("overview");
    setServerSettingsId(serverId);
    setScreen("serverSettings");
    // Make sure members + roles + invites data is warm. Run in parallel so the
    // overlay does not feel sluggish on slow networks.
    Promise.all([
      appStore.loadServerMembers(serverId),
      appStore.loadServerRoles(serverId),
    ]).catch(() => {});
  },

  closeServerSettings: () => {
    if (!acceptsSensitiveEvent()) return;
    setServerSettingsId(null);
    setScreen("chat");
  },

  // ─── Server settings extra actions (Phase D ServerSettingsScreen) ─────

  updateServer: async (
    serverId: string,
    patch: { name?: string; description?: string },
  ) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    await invoke("update_server", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      name: patch.name ?? null,
      description: patch.description ?? null,
    });
    requireCurrentUiSession(sessionEpoch);
    setServers((prev) =>
      prev.map((s) =>
        s.id === serverId
          ? {
              ...s,
              name: patch.name ?? s.name,
              description: patch.description ?? s.description,
            }
          : s,
      ),
    );
  },

  updateChannel: async (
    serverId: string,
    channelId: string,
    patch: { name?: string; topic?: string; nsfw?: boolean; slowmodeSecs?: number },
  ) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    await invoke("update_channel", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      channelId,
      name: patch.name ?? null,
      topic: patch.topic ?? null,
      nsfw: patch.nsfw ?? null,
      slowmodeSecs: patch.slowmodeSecs ?? null,
    });
    requireCurrentUiSession(sessionEpoch);
    setChannelsByServer((prev) => ({
      ...prev,
      [serverId]: (prev[serverId] ?? []).map((c) =>
        c.id === channelId
          ? {
              ...c,
              name: patch.name ?? c.name,
              topic: patch.topic ?? c.topic,
              nsfw: patch.nsfw ?? c.nsfw,
              slowmodeSecs: patch.slowmodeSecs ?? c.slowmodeSecs,
            }
          : c,
      ),
    }));
  },

  reorderChannels: async (
    serverId: string,
    items: Array<{
      channelId: string;
      position: number;
      categoryId?: string | null;
      clearCategory?: boolean;
    }>,
  ) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    // Optimistic local update
    setChannelsByServer((prev) => {
      const list = prev[serverId];
      if (!list) return prev;
      const byId = new Map(list.map((c) => [c.id, c]));
      for (const it of items) {
        const c = byId.get(it.channelId);
        if (!c) continue;
        byId.set(it.channelId, {
          ...c,
          position: it.position,
          categoryId: it.clearCategory
            ? undefined
            : it.categoryId !== undefined
              ? (it.categoryId ?? undefined)
              : c.categoryId,
        });
      }
      const next = Array.from(byId.values()).sort((a, b) => a.position - b.position);
      return { ...prev, [serverId]: next };
    });
    const payload = items.map((it) => ({
      channel_id: it.channelId,
      position: it.position,
      category_id: it.categoryId ?? null,
      clear_category: it.clearCategory ?? false,
    }));
    try {
      await invoke("reorder_channels", {
        serverHttpUrl: serverHttpUrl(),
        userId: uid,
        serverId,
        items: payload,
      });
      requireCurrentUiSession(sessionEpoch);
    } catch (e) {
      rethrowIfStale(e);
      console.error("reorder_channels failed", e);
      // Refresh from server on failure
      await (appStore as any).loadChannels(serverId);
    }
  },

  createRole: async (
    serverId: string,
    name: string,
    permissions: number,
    color?: number,
  ): Promise<Role | null> => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return null;
    const r = await invoke<any>("create_role", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      name,
      permissions,
      color: color ?? null,
    });
    requireCurrentUiSession(sessionEpoch);
    const role = roleFromJSON(r);
    setServerRoles((prev) => ({
      ...prev,
      [serverId]: [...(prev[serverId] ?? []).filter(r => r.id !== role.id), role],
    }));
    return role;
  },

  updateRole: async (
    serverId: string,
    roleId: string,
    patch: { name?: string; permissions?: number; color?: number },
  ) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    const mutationScope = requirePublishedMutationScope();
    await invoke("update_role", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      roleId,
      name: patch.name ?? null,
      permissions: patch.permissions ?? null,
      color: patch.color ?? null,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    setServerRoles((prev) => ({
      ...prev,
      [serverId]: (prev[serverId] ?? []).map((r) =>
        r.id === roleId
          ? {
              ...r,
              name: patch.name ?? r.name,
              permissions: patch.permissions ?? r.permissions,
              color: patch.color ?? r.color,
            }
          : r,
      ),
    }));
  },

  deleteRole: async (serverId: string, roleId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    const mutationScope = requirePublishedMutationScope();
    await invoke("delete_role", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      roleId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    setServerRoles((prev) => ({
      ...prev,
      [serverId]: (prev[serverId] ?? []).filter((r) => r.id !== roleId),
    }));
  },

  assignRole: async (serverId: string, targetUserId: string, roleId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    const mutationScope = requirePublishedMutationScope();
    await invoke("assign_role", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      targetUserId,
      roleId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    setServerMembers((prev) => ({
      ...prev,
      [serverId]: (prev[serverId] ?? []).map((m) =>
        m.userId === targetUserId && !m.roleIds.includes(roleId)
          ? { ...m, roleIds: [...m.roleIds, roleId] }
          : m,
      ),
    }));
  },

  unassignRole: async (serverId: string, targetUserId: string, roleId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    const mutationScope = requirePublishedMutationScope();
    await invoke("unassign_role", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      targetUserId,
      roleId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    setServerMembers((prev) => ({
      ...prev,
      [serverId]: (prev[serverId] ?? []).map((m) =>
        m.userId === targetUserId
          ? { ...m, roleIds: m.roleIds.filter((r) => r !== roleId) }
          : m,
      ),
    }));
  },

  kickMember: async (serverId: string, targetUserId: string, reason?: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    const mutationScope = requirePublishedMutationScope();
    await invoke("kick_server_member", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      targetUserId,
      reason: reason ?? null,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    setServerMembers((prev) => ({
      ...prev,
      [serverId]: (prev[serverId] ?? []).filter((m) => m.userId !== targetUserId),
    }));
  },

  listInvites: async (serverId: string): Promise<any[]> => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return [];
    const mutationScope = requirePublishedMutationScope();
    const invs = await invoke<any[]>("list_invites", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    return invs;
  },

  revokeInvite: async (serverId: string, inviteId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    const mutationScope = requirePublishedMutationScope();
    await invoke("revoke_invite", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      inviteId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
  },

  /** Set up Tauri event listeners for incoming server events. */
  setupEventListeners: () => {
    // App.tsx is hot-reloaded during development. Registering another copy of
    // every native listener on each remount multiplies reconnects and REST
    // refreshes, so the store owns one listener set for its lifetime.
    if (eventListenersInitialized) return Promise.resolve();
    if (eventListenersInitialization) return eventListenersInitialization;
    const initialization = (async () => {
      const registered: UnlistenFn[] = [];
      const register = async <T>(event: string, handler: EventCallback<T>) => {
        registered.push(await listen<T>(event, handler));
      };
      try {
      await register("veil://locked", () => {
      // Native expiry already destroyed key/DB state. Clear renderer plaintext
      // synchronously before any fallible keychain or IPC operation.
      clearSensitiveUi();
      invoke("lock_app").catch((error) => console.error("native auto-lock follow-up failed:", error));
    });

      await register<{ conversations: number; messages: number; duplicates: number; unavailableHistory: number; retainedSenderKeys: number; edits: number; tombstones: number; unavailableConversations: ConversationCryptoDiagnostic[] }>(
      "veil://sync-complete",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        replaceConversationCryptoDiagnostics(event.payload.unavailableConversations ?? []);
        setPinRevision(v => v+1);
        if (event.payload.unavailableHistory > 0) {
          console.warn(
            `offline sync skipped ${event.payload.unavailableHistory} historical message(s) from former members whose identity was never pinned on this device`,
          );
        }
      },
    );

      await register<ConversationCryptoDiagnostic>(
      "veil://conversation-crypto-unavailable",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        upsertConversationCryptoDiagnostic(event.payload);
      },
    );

      await register<unknown>(
      "veil://conversation-available",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        const scope = authenticatedServerScope();
        if (!scope) return;
        let discovered: Conversation;
        try {
          discovered = validatedAvailableConversation(
            event.payload,
            scope.canonicalServerOrigin,
          );
        } catch (error) {
          console.error("native conversation discovery failed its renderer schema boundary", error);
          return;
        }
        // Rooms remain owned by the authenticated Space directory. Only
        // standalone Direct/Circle entries belong in this rail.
        if (discovered.type === "channel") return;
        setConversations((previous) => {
          const existing = previous.find((conversation) => conversation.id === discovered.id);
          if (!existing) return [...previous, discovered];
          if (existing.type !== discovered.type) {
            console.error("native conversation discovery changed a rendered conversation type");
            return previous;
          }
          return previous.map((conversation) => conversation.id === discovered.id
            ? {
              ...conversation,
              name: discovered.name,
              serverOrigin: discovered.serverOrigin,
              peerUserId: discovered.peerUserId,
            }
            : conversation);
        });
      },
    );

      await register<unknown>(
      "veil://message",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        const scope = authenticatedServerScope();
        if (!scope) return;
        let d;
        try {
          d = validatedLiveMessage(event.payload, scope.canonicalServerOrigin);
        } catch (error) {
          console.error("native live message failed its renderer schema boundary", error);
          return;
        }
        const isOwn = d.senderKey === identity();
        const senderName = isOwn ? "You" : (d.senderName?.trim() || "Unknown author");
        nextMessageLoadGeneration(d.conversationId);
        appStore.addMessage({
          id: d.messageId,
          conversationId: d.conversationId,
          senderName,
          senderUserId: d.senderUserId,
          senderKey: d.senderKey,
          senderSigningKey: d.senderSigningKey,
          senderProfileVersion: d.senderProfileVersion,
          senderProfileOrigin: d.senderProfileOrigin,
          senderOrigin: d.senderOrigin,
          senderAuthorContext: d.senderAuthorContext,
          text: d.text,
          timestamp: d.timestamp,
          isOwn,
          replyToId: d.replyToId ?? undefined,
          attachments: d.attachments,
        }, d.conversationType === "channel");

        // Only the native, origin-scoped directory may choose a conversation
        // kind. Server channels deliberately stay out of the DM/group rail.
        const exists = conversations().some((c) => c.id === d.conversationId);
        const conversationType = d.conversationType;
        if (!exists && (conversationType === "dm" || conversationType === "group")) {
          setConversations((prev) => [
            ...prev,
            {
              id: d.conversationId,
              type: conversationType,
              name: d.conversationName?.trim()
                || (conversationType === "dm" ? senderName : "Unknown conversation"),
              serverOrigin: d.senderOrigin,
              peerUserId: conversationType === "dm" ? d.conversationPeerUserId : undefined,
              lastMessage: d.text,
              lastMessageTime: d.timestamp,
              unreadCount: 1,
            },
          ]);
        }
      },
    );

      await register<{ conversationId:string; messageId:string; kind:string }>("veil://direct-alert", event => {
        const { conversationId: id, messageId, kind } = event.payload;
        if (!acceptsAuthenticatedEvent(event.payload) || activeConversationIsVisible(id)
          || !["message","reply"].includes(kind) || !document.hasFocus() || screen() !== "chat"
          || !messages().some(m => !m.isOwn && m.id === messageId && m.conversationId === id)
          || Date.now() - lastRoomToast < 2200) return;
        lastRoomToast = Date.now();
        void import("@/components/ui/toast").then(({ toast }) => {
          if (!acceptsAuthenticatedEvent(event.payload) || screen() !== "chat" || activeConversationIsVisible(id)) return;
          toast.info(kind === "reply" ? "New Direct reply" : "New Direct message", "Open the unread chat to view it.");
        });
      });

      await register<{conversationId:string}>("veil://circle-removed", event => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        const id = event.payload.conversationId;
        if (!conversations().some(c=>c.id===id && c.type==="group")) return;
        if (activeConversationId()===id) setActiveConversationId(null);
        setConversations(list=>list.filter(c=>c.id!==id));
      });
      await register<{conversationId:string}>("veil://circle-ready", event => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        const id = event.payload.conversationId;
        if (activeConversationId()!==id) return;
        setCircleRosterRevision(r=>r+1);
        void appStore.refreshConversationCryptoDiagnostics().catch(()=>{});
        void appStore.distributeSenderKey(id).catch(()=>{});
      });
      await register<{conversationId:string}>("veil://circle-reads", event => {
        if (acceptsAuthenticatedEvent(event.payload) && activeConversationId() === event.payload.conversationId)
          setCircleReadRevision(r => r + 1);
      });
      for (const area of ["Room","Circle"]) await register<{conversationId:string; messageId:string; kind:string}>("veil://" + area.toLowerCase() + "-alert", event => {
        const { conversationId: id, messageId, kind } = event.payload;
        if (!acceptsAuthenticatedEvent(event.payload) || activeConversationIsVisible(id) ||
          !["message","mention","reply"].includes(kind) ||
          !messages().some(m => !m.isOwn && m.id === messageId && m.conversationId === id)) return;
        if (kind !== "message") setRoomAttention(prev => ({...prev,[id]:true}));
        if (!document.hasFocus() || screen() !== "chat" || Date.now() - lastRoomToast < 2200) return;
        lastRoomToast = Date.now();
        void import("@/components/ui/toast").then(({ toast }) => {
          if (!acceptsAuthenticatedEvent(event.payload) || screen() !== "chat" || activeConversationIsVisible(id)) return;
          toast.info(kind === "mention" ? "You were mentioned" : kind === "reply" ? "New reply" : "New " + area + " message",
            "Open the unread " + area + " to view it.");
        });
      });

      await register<{ reason: string }>("veil://disconnected", (event) => {
      if (!matchesPendingOrCurrentAuthenticatedScope(event.payload)) return;
      beginBindingTransition();
      const disconnectedEpoch = captureUiSessionEpoch();
      const affectedConversations = new Set<string>();
      let disconnectedSnapshot: Message[] = [];
      setMessages((previous) => {
        disconnectedSnapshot = previous.map((message) => {
          if (!message.isOwn || !message.pending) return message;
          affectedConversations.add(message.conversationId);
          if (message.queuedDirect) return message;
          return { ...message, pending: false, deliveryUnknown: true };
        });
        return disconnectedSnapshot;
      });
      for (const conversationId of affectedConversations) {
        nextMessageLoadGeneration(conversationId);
        updateConversationPreview(conversationId, disconnectedSnapshot);
      }
      // Native has already removed the matching REST binding. Keep the last
      // SQLCipher snapshot visible, but do not issue another IPC read until a
      // new exact scope has passed the publication gate.
      scheduleReconnect(disconnectedEpoch);
    });

      await register("veil://membership-refresh-required", (event) => {
      if (!acceptsAuthenticatedEvent(event.payload)) return;
      void appStore.connectToServer(true).catch((error) => {
        if (!(error instanceof StaleUiSessionError)) {
          console.error("membership refresh reconnect failed:", error);
        }
      });
    });

      await register<{ conversationId: string }>("veil://direct-receipt", event => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        let receipt: ReturnType<typeof validatedDirectReceipt>;
        try { receipt = validatedDirectReceipt(event.payload); } catch { return; }
        // Keep the current page, scroll anchor, edit state and other rows.
        // Early receipts for still-local UUIDs are applied by the ACK reload.
        setMessages(previous => previous.map(m =>
          m.isOwn && m.conversationId === receipt.conversationId && receipt.ids.has(m.id)
            && m.delivery && m.delivery !== "read" && m.delivery !== receipt.delivery
            ? { ...m, delivery: receipt.delivery } : m));
      });

      await register<{ messageId: string; localMessageId?: string | null; refSeq: number }>(
      "veil://message-ack",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        const { messageId, localMessageId } = event.payload;
        const active = appStore.activeConversation();
        if (active?.type === "group" || active?.type === "channel") {
          void appStore.refreshSenderKeyStatus(active.id).catch(() => {});
        }
        if (!localMessageId || localMessageId === messageId) return;
        acknowledgedOutgoingMessageIds.set(localMessageId, messageId);
        rejectedOutgoingMessageIds.delete(localMessageId);

        // The native client inserts an optimistic local UUID before the
        // gateway assigns the durable message UUID. Keep the UI, reply
        // references and reaction cache on the same identity as the DB.
        let acknowledgedConversationId: string | undefined;
        let acknowledgedSnapshot: Message[] = [];
        setMessages((prev) => {
          const hasLocal = prev.some((message) => message.id === localMessageId);
          if (!hasLocal) return prev;
          acknowledgedConversationId = prev.find(
            (message) => message.id === localMessageId,
          )?.conversationId;
          const hasServer = prev.some((message) => message.id === messageId);
          acknowledgedSnapshot = prev
            .filter((message) => !hasServer || message.id !== localMessageId)
            .map((message) => ({
              ...message,
              id: message.id === localMessageId ? messageId : message.id,
              pending: message.id === localMessageId ? false : message.pending,
              queuedDirect: message.id === localMessageId ? undefined : message.queuedDirect,
              delivery: message.id === localMessageId ? "sent" : message.delivery,
              replyToId: message.replyToId === localMessageId ? messageId : message.replyToId,
            }));
          return acknowledgedSnapshot;
        });
        if (acknowledgedConversationId) {
          nextMessageLoadGeneration(acknowledgedConversationId);
          updateConversationPreview(acknowledgedConversationId, acknowledgedSnapshot);
        }

        setReactions((prev) => {
          const local = prev[localMessageId];
          if (!local) return prev;
          const copy = { ...prev, [messageId]: local };
          delete copy[localMessageId];
          return copy;
        });
        const activeConversation = activeConversationId();
        if (activeConversation) {
          void appStore.loadMessages(activeConversation).catch(() => {});
        }
      },
    );

      await register<{ messageId: string; conversationId: string; newText: string; editTimestamp: number }>(
      "veil://message-edited",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        const d = event.payload;
        nextMessageLoadGeneration(d.conversationId);
        if (activeConversationId() === d.conversationId) setPinRevision(v => v+1);
        let editedSnapshot: Message[] = [];
        let editedLocally = false;
        setMessages((prev) => {
          editedSnapshot = prev.map((m) => {
            if (m.id !== d.messageId) return m;
            editedLocally = true;
            return { ...m, text: d.newText };
          });
          return editedSnapshot;
        });
        if (editedLocally) {
          updateConversationPreview(d.conversationId, editedSnapshot);
        } else if (activeConversationId() === d.conversationId) {
          void appStore.loadMessages(d.conversationId).catch(() => {});
        }
      },
    );

      await register<{ messageId: string; conversationId: string }>(
      "veil://message-deleted",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        const d = event.payload;
        nextMessageLoadGeneration(d.conversationId);
        if (activeConversationId() === d.conversationId) setPinRevision(v => v+1);
        let remainingSnapshot: Message[] = [];
        let deletedLocally = false;
        setMessages((prev) => {
          deletedLocally = prev.some((m) => m.id === d.messageId);
          remainingSnapshot = prev.filter((m) => m.id !== d.messageId);
          return remainingSnapshot;
        });
        if (deletedLocally) {
          updateConversationPreview(d.conversationId, remainingSnapshot);
        } else if (activeConversationId() === d.conversationId) {
          void appStore.loadMessages(d.conversationId).catch(() => {});
        }
      },
    );

      await register<{ conversationId: string; identityKey: string; started: boolean }>(
      "veil://typing",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        const eventEpoch = captureUiSessionEpoch();
        const { conversationId, identityKey, started } = event.payload;
        setTypingUsers((prev) => {
          const copy = { ...prev };
          const set = new Set(copy[conversationId] ?? []);
          if (started) {
            set.add(identityKey);
          } else {
            set.delete(identityKey);
          }
          copy[conversationId] = set;
          return copy;
        });
        // Auto-clear after 5s (in case stop event is lost)
        const timerKey = `${conversationId}:${identityKey}`;
        if (typingTimers[timerKey]) clearTimeout(typingTimers[timerKey]);
        if (started) {
          typingTimers[timerKey] = setTimeout(() => {
            if (!isUiSessionEpochCurrent(eventEpoch)) return;
            setTypingUsers((prev) => {
              const copy = { ...prev };
              const set = new Set(copy[conversationId] ?? []);
              set.delete(identityKey);
              copy[conversationId] = set;
              return copy;
            });
            delete typingTimers[timerKey];
          }, 5000);
        } else {
          delete typingTimers[timerKey];
        }
      },
    );

      await register<{ code: number; message: string; localMessageId?: string | null }>("veil://error", (event) => {
      if (!acceptsAuthenticatedEvent(event.payload)) return;
      console.error("server error:", event.payload);
      const active = appStore.activeConversation();
      if (active?.type === "group" || active?.type === "channel") {
        void appStore.refreshSenderKeyStatus(active.id).catch(() => {});
      }
      const localMessageId = event.payload.localMessageId;
      if (localMessageId) {
        rejectedOutgoingMessageIds.add(localMessageId);
        let found = false;
        let failedConversationId: string | undefined;
        let nextMessages: Message[] = [];
        setMessages((previous) => {
          nextMessages = previous.map((message) => {
          if (message.id !== localMessageId) return message;
          found = true;
          failedConversationId = message.conversationId;
          return { ...message, pending: false, queuedDirect: undefined, failed: true, deliveryUnknown: false };
          });
          return nextMessages;
        });
        if (failedConversationId) {
          nextMessageLoadGeneration(failedConversationId);
          updateConversationPreview(failedConversationId, nextMessages);
        }
        if (!found && activeConversationId()) {
          void appStore.loadMessages(activeConversationId()!).catch(() => {});
        }
      }
    });

      await register<{ messageId: string; conversationId: string; emoji: string; userId: string; username: string; add: boolean }>(
      "veil://reaction",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        const { messageId, emoji, userId: uid, username, add } = event.payload;
        if (emoji === ROOM_PIN || emoji === CIRCLE_PIN || emoji === DIRECT_PIN) {
          if (activeConversationId() === event.payload.conversationId) setPinRevision(v => v+1);
          return;
        }
        setReactions((prev) => {
          const copy = { ...prev };
          const msgR = { ...(copy[messageId] ?? {}) };
          if (add) {
            const existing = msgR[emoji] ?? [];
            if (!existing.some((r) => r.userId === uid)) {
              msgR[emoji] = [...existing, { userId: uid, username }];
            }
          } else {
            msgR[emoji] = (msgR[emoji] ?? []).filter((r) => r.userId !== uid);
            if (msgR[emoji].length === 0) delete msgR[emoji];
          }
          copy[messageId] = msgR;
          return copy;
        });
      },
    );

    // ── Friend / Presence events ──

      await register<{ identityKey: string; status: number; statusText?: string; lastSeen?: number }>(
      "veil://presence",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload) || !connected()) return;
        const { identityKey, status } = event.payload;
        setPresenceMap((prev) => ({ ...prev, [identityKey]: status }));
        // Also update friend list status
        setFriends((prev) =>
          prev.map((f) => {
            // We need to match by identityKey somehow — for now update conversation's online
            return f;
          }),
        );
      },
    );

      await register<{ requestId: string; fromUserId: string; fromUsername: string; message?: string; timestamp: number }>(
      "veil://friend-request",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload) || !connected()) return;
        const d = event.payload;
        setFriendRequests((prev) => [
          ...prev,
          {
            requestId: d.requestId,
            fromUserId: d.fromUserId,
            fromUsername: d.fromUsername,
            message: d.message,
            timestamp: d.timestamp,
            outgoing: false,
          },
        ]);
      },
    );

      await register<{ userId: string; username: string }>(
      "veil://friend-accepted",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload) || !connected()) return;
        const { userId: uid, username } = event.payload;
        // Add to friends list
        setFriends((prev) => {
          if (prev.some((f) => f.userId === uid)) return prev;
          return [...prev, { userId: uid, username, status: 1 }]; // assume online since just connected
        });
        // Remove from pending if it was there
        setFriendRequests((prev) => prev.filter((r) => r.fromUserId !== uid));
      },
    );

      await register<{ userId: string }>(
      "veil://friend-removed",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload) || !connected()) return;
        const { userId: uid } = event.payload;
        setFriends((prev) => prev.filter((f) => f.userId !== uid));
      },
    );

      await register<{ userId: string; profileVersion: string }>(
      "veil://profile-updated",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        const scope = authenticatedServerScope();
        if (!scope) return;
        const { userId: updatedUserId, profileVersion } = event.payload;
        const canonicalUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
        if (
          typeof updatedUserId !== "string"
          || typeof profileVersion !== "string"
          || !canonicalUuid.test(updatedUserId)
          || !/^[1-9][0-9]*$/.test(profileVersion)
          || profileVersion.length > 19
          || BigInt(profileVersion) > 9223372036854775807n
        ) return;
        setProfileUpdateNotice({
          canonicalServerOrigin: scope.canonicalServerOrigin,
          userId: updatedUserId,
          profileVersion,
        });
      },
      );

      await register<{ userId: string }>(
      "veil://identity-changed",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload)) return;
        const scope = authenticatedServerScope();
        const changedUserId = event.payload.userId;
        const canonicalUuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
        if (!scope || typeof changedUserId !== "string" || !canonicalUuid.test(changedUserId)) return;
        setIdentityChangeNotice({
          canonicalServerOrigin: scope.canonicalServerOrigin,
          userId: changedUserId,
        });
      },
    );

      await register<{
      friends: Array<{ userId: string; username: string; status: number; lastSeen?: number }>;
      pendingRequests: Array<{ requestId: string; fromUserId: string; fromUsername: string; message?: string; timestamp: number; outgoing: boolean }>;
    }>(
      "veil://friend-list",
      (event) => {
        if (!acceptsAuthenticatedEvent(event.payload) || !connected()) return;
        const d = event.payload;
        setFriends(d.friends.map((f) => ({ userId: f.userId, username: f.username, status: f.status, lastSeen: f.lastSeen })));
        setFriendRequests(d.pendingRequests.map((r) => ({
          requestId: r.requestId,
          fromUserId: r.fromUserId,
          fromUsername: r.fromUsername,
          message: r.message,
          timestamp: r.timestamp,
          outgoing: r.outgoing,
        })));
        setFriendDirectoryReady(true);
      },
    );

    // ── Server / Channel events ──

    // ServerEvent::EventType — keep in sync with veil/v1/server.proto
    const SE_CREATED = 0;
    const SE_UPDATED = 1;
    const SE_DELETED = 2;
    const SE_MEMBER_JOINED = 3;
    const SE_MEMBER_LEFT = 4;
    const SE_MEMBER_KICKED = 5;
    const SE_ROLE_CREATED = 7;
    const SE_ROLE_UPDATED = 8;
    const SE_ROLE_DELETED = 9;

      await register<{
      eventType: number;
      serverId: string;
      serverInfo?: { id: string; name: string; ownerIdentityKey: string };
      memberInfo?: { identityKey: string; username: string; roleIds: string[]; reason?: string };
      roleInfo?: { id: string; name: string; permissions: number; position: number; color?: number };
    }>("veil://server-event", (event) => {
      if (!acceptsAuthenticatedEvent(event.payload)) return;
      const d = event.payload;
      switch (d.eventType) {
        case SE_CREATED:
        case SE_UPDATED:
          // Server doesn't ship full owner_id/created_at in WS event — refetch.
          appStore.loadServers();
          break;
        case SE_DELETED:
          setServers((prev) => prev.filter((s) => s.id !== d.serverId));
          if (activeServerId() === d.serverId) {
            setActiveServerId(null);
            setActiveChannelId(null);
          }
          break;
        case SE_MEMBER_JOINED:
        case SE_MEMBER_LEFT:
        case SE_MEMBER_KICKED:
          // Refresh the member list for that server if it's currently loaded.
          if (serverMembers()[d.serverId]) appStore.loadServerMembers(d.serverId);
          break;
        case SE_ROLE_CREATED:
        case SE_ROLE_UPDATED:
        case SE_ROLE_DELETED:
          if (serverRoles()[d.serverId]) appStore.loadServerRoles(d.serverId);
          if (serverMembers()[d.serverId]) appStore.loadServerMembers(d.serverId);
          if (channelsByServer()[d.serverId]) void appStore.loadChannels(d.serverId, false);
          break;
      }
    });

    // ChannelEvent::EventType
    const CE_CREATED = 0;
    const CE_UPDATED = 1;
    const CE_DELETED = 2;
    const CE_REORDERED = 3;

      await register<{
      eventType: number;
      serverId: string;
      channel: {
        id: string;
        serverId: string;
        name: string;
        channelType: number;
        categoryId?: string;
        position: number;
        topic?: string;
      };
    }>("veil://channel-event", (event) => {
      if (!acceptsAuthenticatedEvent(event.payload)) return;
      const d = event.payload;
      const ch = d.channel;
      switch (d.eventType) {
        case CE_CREATED:
        case CE_UPDATED:
        case CE_REORDERED:
          // Refetch full channel list (event payload lacks nsfw/slowmode/conv_id).
          appStore.loadChannels(d.serverId);
          break;
        case CE_DELETED:
          setChannelsByServer((prev) => ({
            ...prev,
            [d.serverId]: (prev[d.serverId] ?? []).filter((c) => c.id !== ch.id),
          }));
          if (activeChannelId() === ch.id) setActiveChannelId(null);
          break;
      }
    });

      let pendingLinkEventObserved = false;
      await register<PendingVeilLink>("veil://pending-link", (event) => {
        pendingLinkEventObserved = true;
        const value = pendingVeilLinkFromJSON(event.payload);
        setPendingVeilLink(value);
      });
      const pendingValue = await invoke<unknown>("get_pending_veil_link");
      // Listener registration must precede the snapshot so a Link cannot be
      // missed between the two operations. If any event arrived after the
      // listener became live, that event is newer authority and the startup
      // snapshot must not visually roll it back. Native flow_id checks already
      // make such a rollback fail closed; this guard keeps renderer state
      // linear with the same authority.
      if (!pendingLinkEventObserved) {
        setPendingVeilLink(pendingValue === null ? null : pendingVeilLinkFromJSON(pendingValue));
      }

      let pendingNodeAccessEventObserved = false;
      await register<PendingNodeAccessPass>("veil://pending-node-access-pass", (event) => {
        pendingNodeAccessEventObserved = true;
        const value = pendingNodeAccessPassFromJSON(event.payload);
        setPendingNodeAccessPass(value);
        if (value && !connected() && screen() !== "locked") {
          setScreen("onboarding");
          const endpoints = nodeAccessEndpointsFromOrigin(value.canonicalOrigin);
          setServerEndpoints(endpoints.ws, endpoints.http);
        }
      });
      const pendingNodeAccessValue = await invoke<unknown>("get_pending_node_access_pass");
      if (!pendingNodeAccessEventObserved) {
        const value = pendingNodeAccessValue === null
          ? null
          : pendingNodeAccessPassFromJSON(pendingNodeAccessValue);
        setPendingNodeAccessPass(value);
        if (value && !connected() && screen() !== "locked") {
          setScreen("onboarding");
          const endpoints = nodeAccessEndpointsFromOrigin(value.canonicalOrigin);
          setServerEndpoints(endpoints.ws, endpoints.http);
        }
      }
      if (typeof document !== "undefined") {
        const markVisibleConversationRead = () => {
          if (document.visibilityState === "hidden") return;
          const conversationId = activeConversationId();
          if (conversationId && activeConversationIsVisible(conversationId)) void appStore.markConversationRead(conversationId);
        };
        document.addEventListener("visibilitychange", markVisibleConversationRead);
        window.addEventListener("focus", markVisibleConversationRead);
        registered.push(() => window.removeEventListener("focus", markVisibleConversationRead));
        registered.push(() => document.removeEventListener(
          "visibilitychange",
          markVisibleConversationRead,
        ));
      }
      eventListenersInitialized = true;
    } catch (error) {
      for (const unlisten of registered.reverse()) {
        try {
          unlisten();
        } catch {
          // Continue removing the rest of a partially installed listener set.
        }
      }
      eventListenersInitialized = false;
        throw error;
      }
    })();
    eventListenersInitialization = initialization;
    return initialization.finally(() => {
      if (eventListenersInitialization === initialization) {
        eventListenersInitialization = null;
      }
    });
  },

  listRoomAccessRules: async (channelId: string): Promise<RoomAccessRule[]> => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return [];
    const mutationScope = requirePublishedMutationScope();
    const rows = await invoke<Array<any>>("list_channel_overwrites", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      channelId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    return rows.map((row) => ({
      targetId: row.target_id,
      targetType: row.target_type,
      allow: row.allow,
      deny: row.deny,
    }));
  },

  upsertRoomAccessRule: async (channelId: string, rule: RoomAccessRule) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    const mutationScope = requirePublishedMutationScope();
    await invoke("upsert_channel_overwrite", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      channelId,
      targetId: rule.targetId,
      targetType: rule.targetType,
      allow: rule.allow,
      deny: rule.deny,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
  },

  banMember: async (serverId: string, targetUserId: string, reason?: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    const mutationScope = requirePublishedMutationScope();
    await invoke("ban_server_member", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      targetUserId,
      reason: reason ?? null,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    setServerMembers((previous) => ({
      ...previous,
      [serverId]: (previous[serverId] ?? []).filter((member) => member.userId !== targetUserId),
    }));
  },

  listBans: async (serverId: string): Promise<ServerBan[]> => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return [];
    const mutationScope = requirePublishedMutationScope();
    const rows = await invoke<Array<any>>("list_server_bans", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
    return rows.map((row) => ({
      userId: row.user_id,
      username: row.username,
      bannedBy: row.banned_by,
      reason: row.reason ?? undefined,
      createdAt: row.created_at,
    }));
  },

  unbanMember: async (serverId: string, targetUserId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    const mutationScope = requirePublishedMutationScope();
    await invoke("unban_server_member", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      targetUserId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
  },

  revokeAllInvites: async (serverId: string) => {
    const sessionEpoch = captureUiSessionEpoch();
    const uid = userId();
    if (!uid) return;
    const mutationScope = requirePublishedMutationScope();
    await invoke("revoke_all_invites", {
      serverHttpUrl: serverHttpUrl(),
      userId: uid,
      serverId,
      ...authenticatedMutationScopeArgs(mutationScope),
    });
    requireCurrentMutationScope(sessionEpoch, mutationScope);
  },

  // ─── Phase 6: OpenMLS orchestration ────────────────

};
