import { createSignal } from "solid-js";
import { fireEvent, render, screen, waitFor } from "@solidjs/testing-library";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createDirectTools } from "@/components/chat/DirectTools";
import { directExcerpt, directLinks, orderedDirects } from "@/lib/directLibrary";
import type { Conversation } from "@/stores/app";

const api = vi.hoisted(() => ({
  scope: { userId:"550e8400-e29b-41d4-a716-446655440001", bindingGeneration:"7", canonicalServerOrigin:"https://example.com:443" },
  invoke:vi.fn(), jump:vi.fn(), verify:vi.fn(), preference:vi.fn(),
}));
vi.mock("@tauri-apps/api/core", () => ({ invoke: api.invoke }));
vi.mock("@/stores/app", () => ({
  DIRECT_PIN:"veil.direct.pin.v1",
  appStore: { authenticatedServerScope: () => api.scope, pinRevision: () => 0, messages: () => [], setDirectPreference:api.preference },
}));
const chat: Conversation = {
  id:"550e8400-e29b-41d4-a716-446655440002", type:"dm", peerKey:"22".repeat(32),
  peerUserId:"550e8400-e29b-41d4-a716-446655440003", name:"Bob", unreadCount:0,
  serverOrigin:api.scope.canonicalServerOrigin,
};
const message = {
  id:"550e8400-e29b-41d4-a716-446655440004", conversationId:chat.id, senderKey:"11".repeat(32),
  text:"Контур", senderName:"You", timestamp:1000,createdAt:"1970-01-01T00:00:01Z",
  isOwn:true, pending:false,failed:false,deliveryUnknown:false,attachments:[],
};
const binding={expectedServerOrigin:chat.serverOrigin,expectedBindingGeneration:"7"};
function setup(){
  const [active, setActive] = createSignal<Conversation|undefined>(chat);
  render(() => {
    const tools = createDirectTools({chat:active,jump:api.jump,download:vi.fn(),verify:api.verify});
    return <><tools.Controls/><tools.Actions message={message}/></>;
  });
  return setActive;
}
beforeEach(() => {
  vi.resetAllMocks();
  api.invoke.mockImplementation(async name => name === "direct_library" ? {messages:[message],next:null} : []);
});
describe("Direct library", () => {
  it("pins without mutating the directory or reordering peers within a section", () => {
    const other={...chat,id:"b",name:"Boris",direct:{pinned:true,mode:"all" as const,blocked:false}};
    const list=[chat,other,{...chat,id:"c",name:"Alice"}];
    expect(orderedDirects(list,"BO").map(c=>c.id)).toEqual(["b",chat.id]);
    expect(list[0]).toBe(chat);
  });
  it("does not promote credentials, control characters or non-web schemes to links", () => {
    expect(directLinks("file:///a https://user:pw@example.org javascript:abc https://example.org/a. https://example.org/a https://e.test/\u202ex"))
      .toEqual(["https://example.org/a"]);
    expect(directExcerpt("x".repeat(1000)+" Контур","контур")).toContain("Контур");
  });
  it("opens with the physical shortcut in a non-Latin layout and jumps by message id", async () => {
    setup();
    fireEvent.keyDown(window,{ctrlKey:true,shiftKey:true,key:"А",code:"KeyF"});
    const input=screen.getByRole("textbox");
    await screen.findByText("Контур");
    expect(input).toHaveFocus();
    expect(api.invoke).toHaveBeenCalledWith("direct_library",expect.objectContaining({conversationId:chat.id,expectedBinding:binding,tab:"search"}));
    fireEvent.keyDown(input,{key:"Enter"});
    expect(api.jump).toHaveBeenCalledWith(message.id);
    expect(screen.queryByRole("textbox")).toBeNull();
  });
  it("follows sparse local search pages and drops stale results when the active peer changes", async () => {
    let finish!: (value:unknown)=>void;
    api.invoke.mockImplementation(async (name,arg) => {
      if (name !== "direct_library") return [];
      if (!arg.before) return {messages:[],next:"246"};
      return new Promise(resolve => {finish=resolve;});
    });
    const change=setup();
    fireEvent.click(screen.getByLabelText("Saved messages"));
    await waitFor(()=>expect(finish).toBeTypeOf("function"));
    change({...chat,id:chat.peerUserId!});
    finish({messages:[message],next:null});
    await Promise.resolve();
    expect(screen.queryByText("Контур")).toBeNull();
    expect(screen.queryByRole("textbox")).toBeNull();
  });
  it("supports virtual keys without scan codes and leaves modal input alone", () => {
    setup();
    const modal=document.createElement("div");
    modal.setAttribute("role","dialog");
    modal.setAttribute("aria-modal","true");
    document.body.append(modal);
    const find=()=>fireEvent.keyDown(window,{ctrlKey:true,shiftKey:true,key:"F",code:""});
    find();
    expect(screen.queryByRole("textbox")).toBeNull();
    modal.remove();
    find();
    expect(screen.getByRole("textbox")).toBeInTheDocument();
  });
  it("keeps the device bookmark and the shared pin on different commands", async () => {
    setup();
    fireEvent.click(screen.getByTitle("Save on this device"));
    await waitFor(()=>expect(api.invoke).toHaveBeenCalledWith("save_direct_message",{
      conversationId:chat.id,messageId:message.id,save:true,expectedBinding:binding,
    }));
    fireEvent.click(screen.getByTitle("Pin for both of you"));
    expect(api.invoke).toHaveBeenCalledWith("toggle_reaction",{
      conversationId:chat.id,messageId:message.id,add:true,userId:api.scope.userId,emoji:"veil.direct.pin.v1",...binding,
    });
  });
  it("requires a separate block confirmation and never marks a contact trusted", async () => {
    setup();
    fireEvent.click(screen.getByLabelText("Direct settings"));
    fireEvent.click(screen.getByText("Block Direct on this device"));
    expect(api.preference).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText("Cancel"));
    fireEvent.click(screen.getByText("Compare identity"));
    expect(api.verify).toHaveBeenCalledWith(chat,expect.any(HTMLElement));
    fireEvent.click(screen.getByLabelText("Direct settings"));
    fireEvent.click(screen.getByText("Block Direct on this device"));
    fireEvent.click(screen.getByText("Block"));
    expect(api.preference).toHaveBeenCalledWith(chat,"block");
    expect(api.invoke).not.toHaveBeenCalledWith("confirm_identity_verification",expect.anything());
  });
});
