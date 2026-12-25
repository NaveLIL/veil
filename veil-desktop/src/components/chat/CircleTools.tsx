import { createEffect, createMemo, createSignal, For, on, onCleanup, Show } from "solid-js";
import { Dynamic } from "solid-js/web";
import { invoke } from "@tauri-apps/api/core";
import { Check, CheckCheck, ChevronDown, Crown, Flame, Leaf, Lock, Moon, Orbit, RefreshCw,
  Search, Settings2, Shield, Sparkles, Sun, Users, Waves, X } from "lucide-solid";
import { appStore, type GroupMember, type Message } from "@/stores/app";
import { IslandDialog } from "@/components/ui/IslandDialog";
import { toast } from "@/components/ui/toast";
import { bindingArgs } from "@/lib/conversationDrafts";
import "./circle.css";

type Peer = Pick<GroupMember, "userId" | "username" | "identityKey">;
type Profile = {name:string; description:string; avatar:number; version:string};
const glyphs = [Users, Orbit, Leaf, Flame, Moon, Waves, Sun, Sparkles];
const labels = ["Initials","Orbit","Leaf","Flame","Moon","Waves","Sun","Sparkles"];
const roles = ["Member","Admin","Owner"];
const bytes = (s:string) => new TextEncoder().encode(s).length;
export function validCircleText(name:string, description="") {
  return !!name.trim() && bytes(name.trim()) <= 100 && bytes(description) <= 512 &&
    !/[\p{Cc}\p{Bidi_Control}]/u.test(name + description);
}
function peer({userId,username,identityKey}:Peer):Peer { return {userId,username,identityKey}; }
const commands = {
  add: "Add member", remove: "Remove member", promote: "Make admin", demote: "Remove admin rights",
  transfer: "Transfer ownership", leave: "Leave Circle", profile: "Save changes",
};
type Action = keyof typeof commands;
export function circleActions(own:number, target:number, extended:boolean):Action[] {
  const result:Action[]=[];
  if (own === 2 && extended && (target === 0 || target === 1))
    result.push(target === 0 ? "promote" : "demote","transfer");
  if (own > target && target >= 0) result.push("remove");
  return result;
}
export function CircleAvatar(props:{name:string; avatar?:number}) {
  return <span class="vc-avatar" data-preset={props.avatar || 0} aria-hidden="true">
    <Show when={props.avatar} fallback={Array.from(props.name.trim())[0]?.toUpperCase() || <Users size={16}/>}>
      <Dynamic component={glyphs[props.avatar!] || Users} size={18} strokeWidth={1.8}/>
    </Show>
  </span>;
}

function Picker(props:{selected:Peer[]; disabled:boolean; choose:(person:Peer)=>void}) {
  const [query,setQuery] = createSignal(""), [busy,setBusy] = createSignal(false), [error,setError] = createSignal("");
  let alive = true;
  onCleanup(() => { alive=false; });
  function pinned(userId:string) {
    return appStore.conversations().find(c=>c.type==="dm" && c.peerUserId===userId
      && c.serverOrigin===appStore.authenticatedServerScope()?.canonicalServerOrigin);
  }
  async function find(name:string, expected?:string) {
    const scope=appStore.authenticatedServerScope();
    if (!name.trim() || props.disabled || busy() || !scope) return;
    setError(""); setBusy(true);
    try {
      const hit=await appStore.searchUser(name.trim());
      if (!alive || scope!==appStore.authenticatedServerScope() || props.disabled) return;
      if (!hit || (expected && expected!==hit.userId) || hit.username.toLowerCase()!==name.trim().toLowerCase()) {
        setError("No matching account. Check the exact username and your connection."); return;
      }
      const known=pinned(hit.userId);
      if(known?.direct?.blocked || (known?.peerKey && known.peerKey!==hit.identityKey)){
        setError("Check this contact in Direct before adding them.");return;
      }
      if (hit.userId===appStore.userId() || props.selected.some(m=>m.userId===hit.userId || m.identityKey===hit.identityKey)) {
        setError("Already included in this Circle."); return;
      }
      props.choose(peer(hit)); setQuery("");
    } catch { if(alive) setError("Could not verify this contact."); }
    finally { if(alive) setBusy(false); }
  }
  const contacts=createMemo(()=>{
    const names=new Map<string,string>();
    const origin=appStore.authenticatedServerScope()?.canonicalServerOrigin;
    for(const c of appStore.conversations()){
      if(c.type==="dm" && c.peerUserId && c.serverOrigin===origin && !c.direct?.blocked && c.peerKey)
        names.set(c.peerUserId,c.name);
    }
    for(const f of appStore.friends()) if(!pinned(f.userId)?.direct?.blocked) names.set(f.userId,f.username);
    for(const p of props.selected) names.delete(p.userId);
    const filter=query().trim().toLowerCase();
    return [...names].filter(([,name])=>name.toLowerCase().includes(filter)).slice(0,32)
      .map(([userId,username])=>({userId,username}));
  });
  return <div class="vc-picker">
    <div class="vc-line">
      <input aria-label="Exact username" placeholder="Exact username" autocomplete="off" spellcheck={false}
        maxLength={96} disabled={busy() || props.disabled} value={query()}
        onInput={e=>{setQuery(e.currentTarget.value);setError("");}}
        onKeyDown={e=>{if(e.key==="Enter"&&!e.isComposing){e.preventDefault();void find(query());}}}/>
      <button disabled={busy()||props.disabled||!query().trim()} onClick={()=>void find(query())}>
        <Search size={14}/>{busy()?"Checking…":"Find"}
      </button>
    </div>
    <Show when={error()}><small role="alert">{error()}</small></Show>
    <Show when={contacts().length}><div class="vc-chips vc-contacts" aria-label="Your contacts">
      <For each={contacts()}>{f=><button disabled={busy()||props.disabled} onClick={()=>void find(f.username,f.userId)}>
        + <bdi>{f.username}</bdi>
      </button>}</For>
    </div></Show>
  </div>;
}

export function CircleCreator(props:{close:()=>void; created:(id:string)=>void}) {
  const [name,setName]=createSignal(""), [selected,setSelected]=createSignal<Peer[]>([]);
  const [busy,setBusy]=createSignal(false), [error,setError]=createSignal(false);
  let alive=true;
  onCleanup(()=>{alive=false;});
  async function create() {
    const scope=appStore.authenticatedServerScope();
    if (!scope || busy() || !validCircleText(name()) || !selected().length) return;
    setBusy(true);setError(false);
    try {
      const id=await appStore.createGroup(name().trim(),selected());
      if(!id) throw Error();
      if(alive && appStore.authenticatedServerScope()===scope) props.created(id);
    } catch { if(alive) setError(true); }
    finally { if(alive) setBusy(false); }
  }
  return <IslandDialog open onClose={props.close} closeDisabled={busy()} title="Create Circle" icon={<Users size={18}/>} width={454}>
    <div class="vc">
      <label>Circle name
        <input value={name()} disabled={busy()} maxLength={100} placeholder="Weekend plans"
          onInput={e=>setName(e.currentTarget.value)} />
      </label>
      <Show when={name()&&!validCircleText(name())}><small role="alert">Use a name up to 100 UTF-8 bytes without control characters.</small></Show>
      <div class="vc-line"><strong>Invite people</strong><small>{selected().length} / 32</small></div>
      <Show when={selected().length}><div class="vc-chips">
        <For each={selected()}>{m=><button aria-label={"Remove "+m.username} disabled={busy()}
          onClick={()=>setSelected(list=>list.filter(p=>p.userId!==m.userId))}><bdi>{m.username}</bdi><X size={13}/></button>}</For>
      </div></Show>
      <Picker selected={selected()} disabled={busy() || selected().length>=32} choose={p=>setSelected(list=>[...list,p])}/>
      <small><Lock size={12}/> Messages are end-to-end encrypted. The Node can see the Circle profile and membership.</small>
      <Show when={error()}><small role="alert">Creation was not confirmed. Check your Circles before trying again.</small></Show>
      <button class="vc-primary" disabled={busy() || !appStore.connected() || !validCircleText(name()) || !selected().length}
        onClick={()=>void create()}>{busy()?"Creating…":"Create Circle"}</button>
    </div>
  </IslandDialog>;
}

type Proposal={action:Exclude<Action,"profile">; person?:Peer};
export function createCircleTools(options:{
  chat:()=>string | null; messages:()=>Message[]; leave:()=>void;
}) {
  const id=createMemo(options.chat), scope=appStore.authenticatedServerScope;
  const [members,setMembers]=createSignal<GroupMember[]>([]), [profile,setProfile]=createSignal<Profile|null>();
  const [open,setOpen]=createSignal(false), [busy,setBusy]=createSignal(false), [error,setError]=createSignal("");
  const [draft,setDraft]=createSignal<Profile>(), [expanded,setExpanded]=createSignal("");
  const [proposal,setProposal]=createSignal<Proposal>();
  const [readers,setReaders]=createSignal<Map<string,Set<string>>>(new Map());
  const own=createMemo(()=>members().find(m=>m.userId===appStore.userId())?.role ?? -1);
  const title=()=>profile()?.name || appStore.activeConversation()?.name || "Circle";
  let lifetime=0, sequence=0;
  function reset() {
    setExpanded("");setProposal();setDraft();setError("");
  }
  async function refresh() {
    const chat=id(), current=scope(), ticket=++sequence;
    if(!chat || !current) return;
    try {
      const [list,info]=await Promise.all([appStore.getGroupMembers(chat),
        invoke<Profile|null>("circle_profile",{conversationId:chat,expectedBinding:bindingArgs(current)})]);
      if(ticket!==sequence || id()!==chat || current!==scope()) return;
      if(!list.some(m=>m.userId===current.userId) || list.some(m=>![0,1,2].includes(m.role))) throw Error();
      if(info && (!validCircleText(info.name,info.description) || !Number.isInteger(info.avatar)
        || !labels[info.avatar] || !/^[1-9]\d*$/.test(info.version))) throw Error();
      setMembers(list.sort((a,b)=>b.role-a.role||a.username.localeCompare(b.username)));
      setProfile(info);
      if(info) appStore.setConversations(prev=>prev.map(c=>
        c.id===chat && (c.name!==info.name || c.circleAvatar!==info.avatar)
          ? {...c,name:info.name,circleAvatar:info.avatar} : c));
      if(draft() && own()<1) setDraft();
    } catch {
      if(ticket===sequence) { setMembers([]);setProfile(undefined);setError("Could not verify the member list. Refresh to try again."); }
    }
  }
  createEffect(on([id,scope],([chat,current])=>{
    lifetime++;sequence++;reset();setOpen(false);setBusy(false);
    setProfile(undefined);setMembers([]);setReaders(new Map());
    if(!chat || !current) return;
    void refresh();
    const timer=setInterval(()=>{if(document.hasFocus() && !busy() && !draft() && !proposal()) void refresh();},45000);
    onCleanup(()=>{clearInterval(timer);sequence++;lifetime++;});
  }));
  createEffect(on(appStore.circleRosterRevision,()=>{
    if(id() && !busy() && !proposal() && !draft()) void refresh();
  },{defer:true}));
  createEffect(()=>{
    const chat=id(), current=scope();
    if(!chat||!current) return;
    appStore.circleReadRevision();
    const ids=options.messages().filter(m=>m.isOwn&&!m.pending&&!m.failed&&!m.deliveryUnknown).map(m=>m.id);
    let active=true;
    const timer=setTimeout(async()=>{
      const rows=new Map<string,Set<string>>();
      try {
        for(let n=ids.length;n>0 && active;n-=200){
          const data=await invoke<[string,string][]>("circle_readers",{
            conversationId:chat, ids:ids.slice(Math.max(0,n-200),n), expectedBinding:bindingArgs(current)
          });
          for(const [msg,key] of data) {
            if(!rows.has(msg)) rows.set(msg,new Set());
            rows.get(msg)!.add(key);
          }
        }
        if(active) setReaders(rows);
      } catch { if(active) setReaders(new Map()); }
    },120);
    onCleanup(()=>{active=false;clearTimeout(timer);});
  });
  async function change(action:Action, person?:Peer) {
    const chat=id(), current=scope(), token=lifetime, edit=draft();
    if(!chat||!current||busy()||own()<0) return;
    if(action==="profile" && (!edit||!validCircleText(edit.name,edit.description))) return;
    setBusy(true);setError("");sequence++;
    const keys=["add","remove","leave","transfer"].includes(action);
    const valid=()=>token===lifetime && current===scope() && chat===id();
    try {
      const result=await invoke<{committed:boolean;ready:boolean}>("circle_change",{
        conversationId:chat,action,peer:person?peer(person):null,
        profile:action==="profile"&&edit?{...edit,name:edit.name.trim()}:null,expectedBinding:bindingArgs(current),
      });
      if(!valid()) return;
      if(!result.committed) throw Error();
      reset();
      if(action==="leave"){
        setOpen(false);appStore.setConversations(list=>list.filter(c=>c.id!==chat));options.leave();return;
      }
      if(keys) {
        void appStore.distributeSenderKey(chat).catch(()=>{});
        if(!result.ready) toast.info("Membership updated","Waiting for the owner and devices to confirm the new keys.");
      }
      await refresh();
    } catch {
      if(!valid()) return;
      setProposal();setDraft();setExpanded("");
      setError("Change not confirmed. Check the current profile and members before trying again.");
      if(keys) void appStore.distributeSenderKey(chat).catch(()=>{});
      await refresh();
    } finally { if(valid()) setBusy(false); }
  }
  const names=(messageId:string)=> {
    const keys=readers().get(messageId);
    if(!keys) return [];
    const lookup=new Map(members().map(m=>[m.identityKey,m.username]));
    return [...keys].map(k=>lookup.get(k) || "Former or unknown member");
  };
  const Receipt=(props:{id:string})=>{
    const list=createMemo(()=>names(props.id));
    return <span class="veil-receipt" tabIndex={list().length?0:undefined} data-delivery={list().length?"read":"sent"}
      title={list().length?"Read by "+list().join(", "):"No read confirmations yet"}
      aria-label={list().length?"Read by "+list().join(", "):"Sent"}>
      <Show when={list().length} fallback={<><Check size={13}/> Sent</>}>
        <CheckCheck size={14}/> Read by {list().length}
      </Show>
    </span>;
  };
  const Controls=()=><Show when={id()}>
    <div class="vra-tools"><button aria-label="Circle settings" title="Circle settings" aria-expanded={open()}
      onClick={()=>{reset();setOpen(true);void refresh();}}><Settings2 size={16}/></button></div>
    <IslandDialog open={open()} closeDisabled={busy()} onClose={()=>{setOpen(false);reset();}}
      title="Circle settings" width={474} icon={<Settings2 size={17}/>}>
      <div class="vc" aria-busy={busy()}>
        <div class="vc-line">
          <CircleAvatar name={draft()?.name || title()} avatar={draft()?.avatar ?? profile()?.avatar}/>
          <div class="vc-summary"><strong><bdi>{title()}</bdi></strong>
            <small>{members().length ? members().length+" members · "+roles[own()] : "Checking membership…"}</small></div>
          <button title="Refresh members" aria-label="Refresh members" disabled={busy()||!!proposal()||!!draft()}
            onClick={()=>{reset();void refresh();}}><RefreshCw size={15}/></button>
          <Show when={own()>=1 && profile() && !draft() && !proposal()}>
            <button onClick={()=>setDraft({...profile()!})}>Edit</button>
          </Show>
        </div>
        <Show when={error()}><small role="alert">{error()}</small></Show>
        <Show when={draft()}>{d=><div class="vc-section">
          <div class="vc-line vc-palettes" role="group" aria-label="Circle avatar">
            <For each={labels}>{(label,i)=><button title={label} aria-label={label} aria-pressed={d().avatar===i()}
              disabled={busy()} onClick={()=>setDraft({...d(),avatar:i()})}>
              <CircleAvatar name={d().name} avatar={i()}/>
            </button>}</For>
          </div>
          <label>Name<input disabled={busy()} value={d().name} maxLength={100} onInput={e=>setDraft({...d(),name:e.currentTarget.value})}/></label>
          <label>Description<input disabled={busy()} value={d().description} maxLength={512} placeholder="What brings you together?"
            onInput={e=>setDraft({...d(),description:e.currentTarget.value})}/></label>
          <small>Visible to the Node. Name {bytes(d().name)} / 100 B · Description {bytes(d().description)} / 512 B</small>
          <div class="vc-line"><button disabled={busy()} onClick={reset}>Cancel</button>
            <button class="vc-primary" disabled={busy()||!validCircleText(d().name,d().description)}
              onClick={()=>void change("profile")}>Save changes</button></div>
        </div>}</Show>
        <Show when={proposal()}>{p=><div class="vc-section">
          <strong>{commands[p().action]} <bdi>{p().person?.username}</bdi>?</strong>
          <small>{p().action==="transfer"?"They will control membership signing and owner rights. You will become an admin.":
            p().action==="add"?"This account will join immediately. Sending waits for the new keys.":
            p().action==="leave"?"You will need a new invitation to return.":
            p().action==="remove"?"Future messages use new keys. Previously received copies stay on their devices.":
            "Admins can edit the profile, add people and remove regular members."}</small>
          <div class="vc-line"><button disabled={busy()} onClick={reset}>Cancel</button>
            <button class="vc-primary" data-danger={["remove","leave","transfer"].includes(p().action)} disabled={busy()}
              onClick={()=>void change(p().action,p().person)}>{busy()?"Updating…":commands[p().action]}</button></div>
        </div>}</Show>
        <Show when={!proposal()&&!draft()&&own()>=0}>
          <Show when={profile()?.description}><small><bdi>{profile()?.description}</bdi></small></Show>
          <Show when={profile()===null}><small>Profile editing, admin roles and ownership transfer require a Node update.</small></Show>
          <Show when={own()>=1 && members().length<33}>
            <strong>Add people</strong><Picker selected={members()} disabled={busy()} choose={person=>setProposal({action:"add",person})}/>
          </Show>
          <div class="vc-list">
            <For each={members()}>{m=>{
              const self=m.userId===appStore.userId();
              const actions=()=>self?[]:circleActions(own(),m.role,!!profile());
              return <div>
                <button class="vc-member" disabled={!actions().length||busy()} aria-expanded={expanded()===m.userId}
                  onClick={()=>setExpanded(prev=>prev===m.userId?"":m.userId)}>
                  <Dynamic component={[Users,Shield,Crown][m.role]} size={15}/>
                  <bdi>{m.username}{self?" (you)":""}</bdi><small>{roles[m.role]}</small>
                  <Show when={actions().length}><ChevronDown size={14}/></Show>
                </button>
                <Show when={expanded()===m.userId}><div class="vc-chips">
                  <For each={actions()}>{a=><button data-danger={a==="remove"} onClick={()=>setProposal({action:a as Proposal["action"],person:peer(m)})}>{commands[a]}</button>}</For>
                </div></Show>
              </div>;
            }}</For>
          </div>
          <Show when={own()!==2} fallback={<small>Transfer ownership before leaving the Circle.</small>}>
            <button data-danger="true" disabled={busy()} onClick={()=>setProposal({action:"leave"})}>Leave Circle</button>
          </Show>
        </Show>
      </div>
    </IslandDialog>
  </Show>;
  return {members,open,Controls,Receipt};
}
