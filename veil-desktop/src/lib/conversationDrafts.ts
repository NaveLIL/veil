import { invoke } from "@tauri-apps/api/core";
import { createEffect, onCleanup, untrack } from "solid-js";
import { appStore, type Message } from "@/stores/app";
import { storedMessageTimestamp, validatedStoredMessages } from "@/lib/identityIpcBoundary";

interface Draft { text: string; reply: Message | null }
type Scope = NonNullable<ReturnType<typeof appStore.authenticatedServerScope>>;
export function bindingArgs(scope: Scope) {
  return { expectedServerOrigin: scope.canonicalServerOrigin, expectedBindingGeneration: scope.bindingGeneration };
}

// One write in flight per chat. A slow save can never overwrite a newer edit
// and a late read can never fill a different conversation's composer.
export function createConversationDrafts(restore: (draft: Draft) => void, warn: () => void) {
  const writes = new Map<string, Draft>();
  const saving = new Set<string>();
  let owner: Scope | null = null;
  let revision = 0;
  let epoch = appStore.originEpoch();

  function reset() {
    owner = null;
    ++revision;
    writes.clear();
    saving.clear();
  }
  onCleanup(reset);

  async function flush(id: string) {
    const scope = owner;
    if (!scope || saving.has(id)) return;
    saving.add(id);
    try {
      while (scope === owner && writes.has(id)) {
        const draft = writes.get(id)!;
        await invoke("save_composer_draft", {
          conversationId: id, text: draft.text, replyToId: draft.reply?.id ?? null, expectedBinding: bindingArgs(scope),
        });
        if (owner === scope && writes.get(id) === draft) writes.delete(id);
      }
    } catch {
      if (owner === scope) warn();
    } finally {
      if (owner === scope) saving.delete(id);
    }
  }

  function save(id: string, text: string, reply: Message | null) {
    if (!owner || epoch !== appStore.originEpoch() || appStore.screen() === "locked") return;
    if (id === appStore.activeConversationId()) ++revision;
    writes.set(id, { text, reply });
    void flush(id);
  }

  createEffect(() => {
    const scope = appStore.authenticatedServerScope();
    const id = appStore.activeConversationId();
    const screen = appStore.screen();
    const connected = appStore.connected() && !appStore.bindingTransitioning() && !appStore.originTransitioning();
    if (epoch !== appStore.originEpoch() || screen === "locked" || screen === "onboarding"
      || (scope && owner && (scope.userId !== owner.userId || scope.canonicalServerOrigin !== owner.canonicalServerOrigin))) reset();
    epoch = appStore.originEpoch();
    const ticket = ++revision;
    if (!scope || !connected) return;
    if (owner !== scope) {
      owner = scope;
      saving.clear();
      for (const pending of writes.keys()) void flush(pending);
    }
    if (!id || screen !== "chat") return;
    const pending = writes.get(id);
    if (pending) return untrack(() => restore(pending));
    void invoke<{ text: string; reply?: unknown } | null>("load_composer_draft", {
      conversationId: id, expectedBinding: bindingArgs(scope),
    }).then(data => {
      if (ticket !== revision || !data || owner !== scope || typeof data.text !== "string" || data.text.length > 4000) return;
      const reply = data.reply ? validatedStoredMessages([data.reply], id, scope.canonicalServerOrigin)[0] : null;
      restore({
        text: data.text,
        reply: reply && { ...reply, senderName: reply.isOwn ? "You" : reply.senderName ?? "Unknown author", timestamp: storedMessageTimestamp(reply) },
      });
    }).catch(() => { if (ticket === revision) warn(); });
  });
  return { save };
}
