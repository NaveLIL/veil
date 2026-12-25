import { afterEach, expect, it, vi } from "vitest";
import { VoiceClip, duration, encodePCM } from "@/lib/voice";
import { trimInactiveHistory, type Message } from "@/stores/app";

afterEach(()=>vi.unstubAllGlobals());

it("encodes exactly the recorded mono sample window", () => {
  expect(duration(120)).toBe("2:00");
  const pcm = new Int16Array([9, 1, -1, -32768, 32767, 8]);
  expect(Array.from(atob(encodePCM(pcm.subarray(1,5))), c => c.charCodeAt(0)))
    .toEqual([1,0,255,255,0,128,255,127]);
});

function setup(getUserMedia: () => Promise<unknown>) {
  const close = vi.fn(async () => {});
  const port = { close: vi.fn(), postMessage: vi.fn(), onmessage: vi.fn() };
  vi.stubGlobal("AudioContext", class {
    sampleRate = 16000;
    audioWorklet = {addModule: async () => {}};
    resume = async () => {};
    close = close;
    createMediaStreamSource = () => ({connect: (node: unknown) => node});
  });
  vi.stubGlobal("AudioWorkletNode", class {
    port = port;
    connect = vi.fn();
    disconnect = vi.fn();
  });
  vi.stubGlobal("navigator", {mediaDevices: {getUserMedia}});
  return {close,port};
}

it("releases microphone permission granted after a conversation change", async () => {
  let resolve!: (stream: unknown) => void;
  const stop = vi.fn();
  const permission = vi.fn(() => new Promise(r => {resolve = r;}));
  const { close } = setup(permission);
  const clip = new VoiceClip();
  const starting = clip.start(vi.fn(), vi.fn());
  await vi.waitFor(() => expect(permission).toHaveBeenCalledOnce());
  clip.discard();
  resolve({getTracks: () => [{stop}]});
  await starting;
  expect(close).toHaveBeenCalledOnce();
  expect(stop).toHaveBeenCalledOnce();
  expect(() => clip.encode()).toThrow();
});

it("stops hardware before review and invalidates cancelled clips", async () => {
  const stop = vi.fn(), update = vi.fn();
  const { port } = setup(async () => ({getTracks: () => [{stop}]}));
  const clip = new VoiceClip();
  await clip.start(update, vi.fn());
  const samples = new Int16Array(3200).fill(8192);
  port.onmessage({data:{samples, done:false}});
  expect(() => clip.encode()).toThrow();
  clip.stop();
  expect(stop).toHaveBeenCalled();
  port.onmessage({data:{samples: new Int16Array(), done:true}});
  expect(update).toHaveBeenLastCalledWith(.2,0,true);
  expect(atob(clip.encode())).toHaveLength(6400);
  expect(samples.every(n => n === 0)).toBe(true);
  clip.discard();
  expect(() => clip.encode()).toThrow();
});

it("bounds inactive history without losing unresolved or visible messages", () => {
  const rows = Array.from({ length: 3000 }, (_,i) => ({
    id: String(i), conversationId: String(Math.floor(i/300)), pending: i===0, failed:i===1,
    deliveryUnknown:i===2, queuedDirect:i===3,
  } as Message));
  const result = trimInactiveHistory(rows, "1");
  expect(result).toHaveLength(5*200+300+4);
  expect(result.slice(0,4)).toEqual(rows.slice(0,4));
  expect(result.filter(m => m.conversationId==="1")).toHaveLength(300);
  expect(result[result.length-1]).toBe(rows[rows.length-1]);
});
