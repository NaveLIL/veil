import { createSignal } from "solid-js";
import { fireEvent, render, screen, waitFor, within } from "@solidjs/testing-library";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createRoomTools } from "@/components/chat/RoomActivity";
import { MessageRenderer } from "@/components/chat/MessageRenderer";
import { mentionDirectory, mentionQuery } from "@/lib/roomMentions";
import { spacePermissions, SpacePermission as P } from "@/security/spacePermissions";
import type { ServerMember, Role } from "@/stores/app";

const api = vi.hoisted(() => ({
  invoke: vi.fn(), scope: {userId:"550e8400-e29b-41d4-a716-446655440001",bindingGeneration:"3",canonicalServerOrigin:"https://example.com:443"},
  jump: vi.fn(), reply: vi.fn(), members: {} as Record<string,ServerMember[]>,
}));
vi.mock("@tauri-apps/api/core", () => ({ invoke: api.invoke }));
vi.mock("@/stores/app", () => ({
  ROOM_PIN:"veil.pin.v1",
  appStore: {
    authenticatedServerScope: () => api.scope, activeServerId: () => "space",
    userId: () => api.scope.userId, serverMembers: () => api.members, pinRevision: () => 0,
  },
}));
const alice = api.scope.userId;
const bob = "550e8400-e29b-41d4-a716-446655440002";
const room = "550e8400-e29b-41d4-a716-446655440003";
const members: ServerMember[] = [alice,bob].map((userId,i)=>({
  userId,username: i ? "bob" : "alice", serverId:"space", roleIds:i ? [] : ["mod"], joinedAt:"",
}));
const message = { id:"550e8400-e29b-41d4-a716-446655440004", conversationId:room, senderName:"Alice",
  senderKey:"11".repeat(32), text:"Release notes", timestamp:1000,createdAt:"1970-01-01T00:00:01Z",
  isOwn:true, pending:false,failed:false,deliveryUnknown:false,attachments:[] };
const data = { mode:"all", pins:[{actors:[alice],message},{actors:[bob],message:{...message,id:bob,text:"Forged"}}] };
function setup() {
  const [current,setCurrent] = createSignal<string|null>(room);
  render(() => {
    let input!: HTMLTextAreaElement;
    const tools = createRoomTools({room:current,input:()=>input,allowed:id=>id===alice,jump:api.jump,reply:api.reply,max:500});
    return <><tools.Controls/><tools.Suggestions/><tools.Actions message={message}/>
      <textarea ref={input} onInput={e=>tools.inspect(e.currentTarget)} onKeyDown={e=>tools.key(e)}/></>;
  });
  return setCurrent;
}
beforeEach(()=>{
  vi.resetAllMocks();
  api.members={space:members};
  api.invoke.mockResolvedValue(data);
});

describe("Room mentions", () => {
  it("only addresses exact, unambiguous handles in this Space", () => {
    const list=mentionDirectory("space", members);
    const text="Hello @bob, @everyone @bob-x user@bob @ALICE";
    expect(list.encode(text)).toBe("Hello <@"+bob+">, @everyone @bob-x user@bob <@"+alice+">");
    expect(list.display(list.encode("@bob"))).toBe("@bob");
    expect(mentionDirectory("other",members).encode("@bob")).toBe("@bob");
    expect(mentionDirectory("space",[...members,{...members[0],username:"Bob"}]).encode("@bob")).toBe("@bob");
    expect(mentionQuery("a@b",3)).toBeUndefined();
    expect(mentionQuery("@bob",2)).toBeUndefined();
  });
  it("inserts with the keyboard at the current caret, preserving the rest", () => {
    setup();
    const input=screen.getByRole("textbox") as HTMLTextAreaElement;
    fireEvent.input(input,{target:{value:"Hi @b again",selectionStart:5,selectionEnd:5}});
    expect(screen.getByRole("option")).toHaveTextContent("bob");
    fireEvent.keyDown(input,{key:"Tab"});
    expect(input.value).toBe("Hi @bob again");
    expect(input.selectionStart).toBe(8);
    expect(screen.queryByRole("option")).toBeNull();
    fireEvent.input(input,{target:{value:"@"}});
    expect(screen.getAllByRole("option")[0]).toHaveTextContent("bob");
    fireEvent.keyDown(input,{key:"Escape"});
    expect(screen.queryByRole("option")).toBeNull();
  });
  it("renders inline mentions as text without changing literal code",()=>{
    const directory=mentionDirectory("space",members);
    const {container}=render(()=><MessageRenderer text={"**<@"+bob+">** and "+String.fromCharCode(96)+"<@"+bob+">"+String.fromCharCode(96)} mentionLabel={directory.label}/>);
    expect(container.querySelector(".veil-mention")).toHaveTextContent("@bob");
    expect(container.querySelector("code")).toHaveTextContent("<@"+bob+">");
  });
});

describe("Room controls",()=>{
  it("requires message moderation, history and sending rights",()=>{
    const roles:Role[] = [
      {id:"base",position:0,name:"all",permissions:P.view|P.send|P.history,isDefault:true,serverId:"space",hoist:false,mentionable:false},
      {id:"mod",position:1,name:"mod",permissions:P.manageMessages,isDefault:false,serverId:"space",hoist:false,mentionable:false},
    ];
    const access=spacePermissions("space","owner",alice,members,roles);
    expect(access.canPin(alice)).toBe(true);
    expect(access.canPin(bob)).toBe(false);
    expect(access.canPin("owner")).toBe(true);
    expect(access.canPin("outsider")).toBe(false);
  });
  it("filters unqualified contributors, jumps to the original and routes replies",async()=>{
    setup();
    fireEvent.click(screen.getByLabelText("Pinned messages"));
    const pinned = await screen.findByText("Release notes");
    expect(screen.queryByText("Forged")).toBeNull();
    fireEvent.click(pinned);
    expect(api.jump).toHaveBeenCalledWith(message.id);
    expect(screen.queryByText("Forged")).toBeNull();
    fireEvent.click(screen.getByLabelText("Reply"));
    expect(api.reply).toHaveBeenCalledWith(message);
  });
  it("binds preference writes to the exact session",async()=>{
    setup();
    fireEvent.click(screen.getByLabelText("Room notifications"));
    fireEvent.click(await screen.findByText("Mute this Room"));
    expect(api.invoke).toHaveBeenCalledWith("set_room_alert_mode", {
      mode:"muted",conversationId:room,expectedBinding:{expectedBindingGeneration:"3",expectedServerOrigin:api.scope.canonicalServerOrigin},
    });
  });
  it("ignores a delayed response from the previous Room",async()=>{
    let resolve!:(v:typeof data)=>void;
    api.invoke.mockReturnValueOnce(new Promise(done=>{resolve=done;})).mockResolvedValue({mode:"all",pins:[]});
    const change=setup();
    change(bob);
    fireEvent.click(screen.getByLabelText("Pinned messages"));
    await screen.findByText(/No pins yet/);
    resolve(data);
    await waitFor(()=>expect(screen.queryByText("Release notes")).toBeNull());
  });
  it("rejects pin previews that escaped the Room",async()=>{
    api.invoke.mockResolvedValue({mode:"all",pins:[{actors:[alice],message:{...message,conversationId:bob}}]});
    setup();
    fireEvent.click(screen.getByLabelText("Pinned messages"));
    const panel=screen.getByRole("region",{name:"Pinned messages"});
    expect(await within(panel).findByText(/Retry/)).toBeVisible();
    expect(screen.queryByText("Release notes")).toBeNull();
  });
});
