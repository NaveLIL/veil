import { fireEvent, render, screen, waitFor } from "@solidjs/testing-library";
import { createSignal } from "solid-js";
import { beforeEach, expect, it, vi } from "vitest";
import { createMediaTools } from "@/components/chat/MediaTools";
import type { Message } from "@/stores/app";

const api = vi.hoisted(() => ({
  scope: {userId:"me", canonicalServerOrigin:"https://example.org:443", bindingGeneration:"12"},
  invoke: vi.fn(), playback: vi.fn(), distribute: vi.fn(), finish: vi.fn(),
}));
vi.mock("@tauri-apps/api/core",()=>({invoke:api.invoke, Channel:class {}}));
vi.mock("@/stores/app",()=>({appStore:{
  authenticatedServerScope:()=>api.scope,
  conversations:()=>[
    {id:"source",type:"group",name:"Source"},
    {id:"target",type:"group",name:"Destination"},
    {id:"blocked",type:"dm",name:"Blocked",direct:{blocked:true}},
    {id:"foreign",type:"dm",name:"Other node",serverOrigin:"https://other.org:443"},
    {id:"quarantined",type:"dm",name:"Quarantined"},
  ],
  conversationCryptoDiagnostics:()=>({quarantined:{}}),
  createAttachmentMediaSource:api.playback, distributeSenderKey:api.distribute,
  activeConversationId:()=>"source", loadConversations:vi.fn(),
}}));
const file={fileName:"sample.wav", ordinal:0, mediaId:"media", plaintextSize:32044, detectedMime:"audio/wav"};
const message={id:"original", text:"hello", conversationId:"source", senderName:"Alice",
  senderKey:"key", timestamp:1, isOwn:false, attachments:[file]};
function mount(size=32044, mime="audio/wav") {
  const [chat,setChat]=createSignal<string|null>("source");
  const item={...message,attachments:[{...file,plaintextSize:size,detectedMime:mime}]};
  const [messages,setMessages]=createSignal<Message[]>([item]);
  render(()=>{
    const tools=createMediaTools({
      chat,messages, save:vi.fn(), size:String, saving:()=>null, reply:()=>null,
      clearReply:vi.fn(),busy:()=>false,transfers:{finish:api.finish,update:vi.fn()} as never,
    });
    return <><tools.Attachment file={item.attachments[0]} message={item}/><tools.Action message={item}/><tools.Dialogs/></>;
  });
  return {setChat,setMessages};
}
const click=(name: string|RegExp)=>fireEvent.click(screen.getByRole("button",{name}));
beforeEach(()=>{vi.clearAllMocks();api.invoke.mockResolvedValue(true);});
it("releases a playback capability even if it arrives after the chat closes",async()=>{
  let resolve!: (url:string)=>void;
  api.playback.mockReturnValue(new Promise(r=>{resolve=r;}));
  const {setChat}=mount();
  click("Preview sample.wav");
  await waitFor(()=>expect(api.playback).toHaveBeenCalledWith("original",0));
  setChat(null);
  resolve("test-session");
  await waitFor(()=>expect(api.invoke).toHaveBeenCalledWith("close_media_source",{url:"test-session"}));
});
it("offers only eligible chats and binds forwarding to the original, files and scope",async()=>{
  mount();
  click("Forward message");
  await screen.findByText("Destination");
  for(const name of ["Source","Blocked","Other node","Quarantined"]) expect(screen.queryByText(name)).toBeNull();
  click(/Destination/);
  expect(api.invoke).not.toHaveBeenCalled();
  click("Forward to Destination");
  await waitFor(()=>expect(api.invoke).toHaveBeenCalledWith("forward_message",expect.objectContaining({
    sourceId:"source",conversationId:"target",messageId:"original",expectedFiles:["media"],expectedText:"hello",
    expectedBinding:{expectedServerOrigin:api.scope.canonicalServerOrigin,expectedBindingGeneration:"12"},
  })));
  expect(api.distribute).toHaveBeenCalledWith("target");
});
it("cancels a forward when the source changes during key distribution",async()=>{
  let resume!:()=>void;
  api.distribute.mockReturnValueOnce(new Promise<void>(r=>{resume=r;}));
  const {setMessages}=mount();
  click("Forward message");
  await screen.findByText("Destination");
  click(/Destination/);
  click("Forward to Destination");
  setMessages([{...message,text:"edited"}]);
  resume();
  await waitFor(()=>expect(api.finish).toHaveBeenCalled());
  expect(api.invoke).not.toHaveBeenCalled();
});
it("does not inline SVG or offer oversized transfers",async()=>{
  mount(33*1024**2,"image/svg+xml");
  expect(screen.queryByRole("button",{name:/Preview/})).toBeNull();
  click("Forward message");
  await screen.findByText(/32 MiB/);
  expect(screen.queryByText("Destination")).toBeNull();
  expect(api.invoke).not.toHaveBeenCalled();
});
