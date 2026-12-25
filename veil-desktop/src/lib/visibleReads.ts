import { createEffect, onCleanup } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { appStore } from "@/stores/app";
import { bindingArgs } from "./conversationDrafts";

export function visibleIncoming(viewport: HTMLElement, island: HTMLElement): string[] {
  const bounds = viewport.getBoundingClientRect();
  const jump = island.parentElement?.querySelector(".veil-timeline-jump");
  const bottom = Math.min(bounds.bottom, island.getBoundingClientRect().top,
    jump?.getBoundingClientRect().top ?? Infinity);
  if (bottom <= bounds.top || bounds.width <= 0) return [];
  return Array.from(viewport.querySelectorAll<HTMLElement>("[data-incoming-id]"))
    .filter(row => {
      const box = row.getBoundingClientRect();
      return box.height > 0 && box.bottom <= bottom && box.bottom > bounds.top
        && (box.top >= bounds.top || box.height > bottom - bounds.top)
        && box.left < bounds.right && box.right > bounds.left;
    }).map(row => row.dataset.incomingId!);
}

// Receipt scope follows the authenticated chat and actual visible text, not
// the local sidebar's unread badge. Wait for scrolling and transitions to settle.
export function watchVisibleReads(
  viewport: () => HTMLElement | undefined, island: () => HTMLElement | undefined,
  visible: () => boolean,
) {
  createEffect(() => {
    const scope = appStore.authenticatedServerScope();
    const chat = appStore.activeConversation();
    if (!scope || !chat || chat.type === "channel" || !appStore.connected()
      || (chat.type === "group" && appStore.senderKeyStatus()[chat.id] !== "ready") || appStore.bindingTransitioning()
      || appStore.screen() !== "chat" || !visible()) return;
    const seen = new Set<string>();
    let timer: ReturnType<typeof setTimeout>;
    let alive = true;
    const inspect = () => {
      const list = viewport(), bar = island();
      if (!alive || !list?.isConnected || !bar?.isConnected || document.visibilityState !== "visible"
        || !document.hasFocus() || document.querySelector('[role="dialog"][aria-modal="true"]')) return;
      const ids = visibleIncoming(list, bar).filter(id => !seen.has(id)).slice(0, 200);
      if (!ids.length) return;
      ids.forEach(id => seen.add(id));
      void invoke(chat.type === "group" ? "circle_visible" : "mark_visible_messages_read", {
        conversationId: chat.id, ids, expectedBinding: bindingArgs(scope),
      }).catch(() => { for (const id of ids) seen.delete(id); });
    };
    const schedule = () => {
      clearTimeout(timer);
      timer = setTimeout(inspect, 450);
    };
    window.addEventListener("focus", schedule);
    window.addEventListener("resize", schedule);
    document.addEventListener("visibilitychange", schedule);
    document.addEventListener("scroll", schedule, true);
    const observer = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(schedule);
    createEffect(() => {
      appStore.messages();
      schedule();
      observer?.disconnect();
      const bar = island(), list = viewport();
      if (bar && list) {
        observer?.observe(bar);
        observer?.observe(list);
      }
    });
    onCleanup(() => {
      alive = false;
      observer?.disconnect();
      clearTimeout(timer);
      window.removeEventListener("focus", schedule);
      window.removeEventListener("resize", schedule);
      document.removeEventListener("visibilitychange", schedule);
      document.removeEventListener("scroll", schedule, true);
    });
  });
}
