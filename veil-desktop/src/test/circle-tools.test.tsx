import { fireEvent, render, screen, waitFor } from "@solidjs/testing-library";
import { beforeEach, expect, it, vi } from "vitest";
import { CircleCreator, circleActions, validCircleText, createCircleTools } from "@/components/chat/CircleTools";

const api=vi.hoisted(()=>({
  scope:{userId:"A",canonicalServerOrigin:"https://example.org:443",bindingGeneration:"3"},
  search:vi.fn(),create:vi.fn(),invoke:vi.fn(),members:vi.fn(),
}));
vi.mock("@tauri-apps/api/core",()=>({invoke:api.invoke}));
vi.mock("@/stores/app",()=>({appStore:{
  authenticatedServerScope:()=>api.scope, userId:()=>api.scope.userId, friends:()=>[],
  connected:()=>true, conversations:()=>[], searchUser:api.search, createGroup:api.create, getGroupMembers:api.members,
  distributeSenderKey:async()=>{},circleReadRevision:()=>0,circleRosterRevision:()=>0,setConversations:vi.fn(),activeConversation:()=>({name:"QA"}),
}}));
const contact=(username:string)=>({userId:username,username,identityKey:username.repeat(64)});
beforeEach(()=>{
  vi.clearAllMocks();
  api.search.mockImplementation(async(name:string)=>contact(name));
});
it("restricts role controls by hierarchy and node capability",()=>{
  expect(circleActions(0,0,true)).toEqual([]);
  expect(circleActions(1,1,true)).toEqual([]);
  expect(circleActions(1,0,true)).toEqual(["remove"]);
  expect(circleActions(2,1,true)).toEqual(["demote","transfer","remove"]);
  expect(circleActions(2,0,false)).toEqual(["remove"]);
  expect(validCircleText("я".repeat(50))).toBe(true);
  expect(validCircleText("я".repeat(51))).toBe(false);
  expect(validCircleText("team\u202e")).toBe(false);
  expect(validCircleText("team","a".repeat(513))).toBe(false);
});
it("creates with two exact contacts and retires a pending completion on lock",async()=>{
  let finish!:(id:string)=>void;
  api.create.mockImplementation(()=>new Promise<string>(resolve=>{finish=resolve;}));
  const created=vi.fn();
  const dialog=render(()=><CircleCreator created={created} close={vi.fn()}/>);
  fireEvent.input(await screen.findByLabelText("Circle name"),{target:{value:"Orbit"}});
  for(const name of ["B","C","B"]){
    fireEvent.input(screen.getByLabelText("Exact username"),{target:{value:name}});
    fireEvent.click(screen.getByRole("button",{name:"Find"}));
    await waitFor(()=>expect(screen.getByLabelText("Exact username")).not.toBeDisabled());
  }
  expect(screen.getByRole("alert")).toHaveTextContent("Already included");
  fireEvent.click(screen.getByRole("button",{name:"Create Circle"}));
  expect(api.create).toHaveBeenCalledWith("Orbit",[contact("B"),contact("C")]);
  dialog.unmount();finish("older-chat");await Promise.resolve();
  expect(created).not.toHaveBeenCalled();
});
it("requires a second action to transfer and sends the exact peer and binding",async()=>{
  api.members.mockResolvedValue([{...contact("A"),role:2},{...contact("B"),role:0}]);
  api.invoke.mockImplementation(async(op:string)=>op==="circle_profile"
    ? {name:"Orbit",avatar:3,description:"Team",version:"1"} : op==="circle_readers"?[]:{committed:false});
  render(()=>{
    const tools=createCircleTools({chat:()=>"one",messages:()=>[],leave:vi.fn()});
    return <tools.Controls/>;
  });
  fireEvent.click(screen.getByLabelText("Circle settings"));
  fireEvent.click(await screen.findByText("B"));
  fireEvent.click(screen.getByRole("button",{name:"Transfer ownership"}));
  expect(api.invoke.mock.calls.filter(c=>c[0]==="circle_change")).toHaveLength(0);
  expect(await screen.findByText(/You will become an admin/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button",{name:"Transfer ownership"}));
  expect(api.invoke).toHaveBeenCalledWith("circle_change",{conversationId:"one",peer:contact("B"),
    profile:null,action:"transfer",expectedBinding:{expectedServerOrigin:api.scope.canonicalServerOrigin,expectedBindingGeneration:"3"}});
});
