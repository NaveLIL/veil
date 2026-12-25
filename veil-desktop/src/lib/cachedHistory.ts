import { invoke } from "@tauri-apps/api/core";
import { createEffect, createResource, createSignal, on, type Accessor } from "solid-js";
import { storedMessageTimestamp, validatedStoredMessages } from "@/lib/identityIpcBoundary";
import type { Conversation, Message } from "@/stores/app";

type CachedConversation = Pick<Conversation, "id" | "type" | "peerKey" | "peerUserId"> & { name: string | null };

export function createCachedHistory(origin: Accessor<string | undefined>) {
  const [directory, { refetch: reloadDirectory, mutate: setDirectory }] = createResource(origin, async (canonicalServerOrigin) => {
    try {
      const rows = await invoke<CachedConversation[]>("list_cached_conversations", { canonicalServerOrigin });
      const conversations = rows.map((row): Conversation => ({
        ...row,
        name: row.name || row.id.slice(0, 8),
        peerKey: row.peerKey ?? undefined,
        peerUserId: row.peerUserId ?? undefined,
        serverOrigin: canonicalServerOrigin,
        unreadCount: 0,
      }));
      return { origin: canonicalServerOrigin, conversations, failed: false };
    } catch {
      return { origin: canonicalServerOrigin, conversations: [], failed: true };
    }
  });
  const [selectedId, setSelectedId] = createSignal<string>();
  const [rows, setRows] = createSignal<Message[]>([]);
  const [loading, setLoading] = createSignal(false);
  const [failed, setFailed] = createSignal(false);
  const [hasMore, setHasMore] = createSignal(false);
  let request = 0;

  const conversations = () => {
    const current = directory();
    return current && current.origin === origin() ? current.conversations : [];
  };
  const selected = () => conversations().find((conversation) => conversation.id === selectedId());
  const clearSelection = () => {
    request += 1;
    setSelectedId(undefined);
    setRows([]);
    setLoading(false);
    setFailed(false);
    setHasMore(false);
  };
  createEffect(on(origin, () => {
    clearSelection();
    setDirectory(undefined);
  }, { defer: true }));

  const load = async (beforeMessageId: string | null = null) => {
    const canonicalServerOrigin = origin();
    const conversationId = selected()?.id;
    if (!canonicalServerOrigin || !conversationId || loading()) return false;
    const version = ++request;
    const isCurrent = () => version === request
      && origin() === canonicalServerOrigin && selected()?.id === conversationId;
    setLoading(true);
    setFailed(false);
    try {
      const page = validatedStoredMessages(await invoke("get_cached_messages", {
        canonicalServerOrigin, conversationId, beforeMessageId,
      }), conversationId, canonicalServerOrigin);
      if (!isCurrent()) return false;
      const messages = page.map((message): Message => ({
        ...message,
        senderName: message.isOwn ? "You" : message.senderName?.trim() || "Unknown author",
        timestamp: storedMessageTimestamp(message),
      }));
      setHasMore(page.length === 200);
      setRows((previous) => beforeMessageId ? [...messages, ...previous] : messages);
      return true;
    } catch {
      if (isCurrent()) setFailed(true);
      return false;
    } finally {
      if (isCurrent()) setLoading(false);
    }
  };

  return {
    conversations,
    directoryLoading: () => directory.loading,
    directoryFailed: () => directory()?.origin === origin() && directory()?.failed === true,
    reloadDirectory,
    selected,
    clearSelection,
    select(id: string) {
      if (selected()?.id === id || !conversations().some((conversation) => conversation.id === id)) return;
      clearSelection();
      setSelectedId(id);
      void load();
    },
    messages: () => selected() ? rows() : [],
    loading,
    failed,
    hasMore,
    loadOlder: () => load(rows()[0]?.id ?? null),
  };
}
