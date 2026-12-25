import processor from "./voice-capture.js?url&no-inline";

const rate = 16_000;
export const duration = (seconds: number) =>
  Math.floor(seconds / 60) + ":" + String(Math.floor(seconds % 60)).padStart(2, "0");

export function encodePCM(pcm: Int16Array) {
  const bytes = new Uint8Array(pcm.buffer, pcm.byteOffset, pcm.byteLength);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(binary);
}

// One short-lived handle per user gesture. Late permission results must be released too.
export class VoiceClip {
  private stream?: MediaStream;
  private context?: AudioContext;
  private node?: AudioWorkletNode;
  private player?: AudioBufferSourceNode;
  private samples = new Int16Array(120 * rate);
  private count = 0;
  private closed = false;
  private timer?: ReturnType<typeof setTimeout>;

  async start(update: (time: number, peak: number, done: boolean) => void, failed: () => void) {
    const context = this.context = new AudioContext({ sampleRate: rate });
    if (context.sampleRate !== rate) throw Error("Unsupported sample rate");
    await context.resume();
    if (this.closed) return;
    await context.audioWorklet.addModule(processor);
    if (this.closed) return;
    const stream = await navigator.mediaDevices.getUserMedia({ audio: {
      channelCount: 1, echoCancellation: true, noiseSuppression: true
    }, video: false });
    if (this.closed) { stream.getTracks().forEach(t => t.stop()); return; }
    this.stream = stream;
    const node = this.node = new AudioWorkletNode(context, "veil-voice", { channelCount: 1, channelCountMode: "explicit" });
    node.onprocessorerror = failed;
    for (const track of stream.getTracks()) track.onended = () => this.stop();
    node.port.onmessage = ({ data: { samples, done } }: MessageEvent<{samples: Int16Array; done: boolean}>) => {
      if (this.closed || this.node !== node) return;
      if (samples.length > this.samples.length - this.count) return failed();
      this.samples.set(samples, this.count);
      this.count += samples.length;
      let peak = 0;
      for (const sample of samples) peak = Math.max(peak, Math.abs(sample));
      samples.fill(0);
      if (done) this.releaseMic();
      update(this.count / rate, peak / 32768, done);
    };
    const input = context.createMediaStreamSource(stream);
    input.connect(node).connect(context.destination);
    this.timer = setTimeout(() => this.stop(), 120_000);
  }

  stop() {
    this.stream?.getTracks().forEach(t => t.stop());
    this.node?.port.postMessage("finish");
  }

  private releaseMic() {
    clearTimeout(this.timer);
    this.stream?.getTracks().forEach(t => { t.onended = null; t.stop(); });
    this.stream = undefined;
    this.node?.port.close();
    this.node?.disconnect();
    this.node = undefined;
  }

  encode() {
    if (this.closed || this.node || this.count < rate / 5) throw Error("Recording unavailable");
    return encodePCM(this.samples.subarray(0, this.count));
  }

  async play(done: () => void) {
    const ctx = this.context;
    if (!ctx || this.closed || this.node) return;
    await ctx.resume();
    if (this.closed) return;
    this.pause();
    const source = this.player = ctx.createBufferSource();
    const audio = source.buffer = ctx.createBuffer(1, this.count, rate);
    const data = audio.getChannelData(0);
    for (let i = 0; i < data.length; i++) data[i] = this.samples[i] / 32768;
    source.onended = () => { if (this.player === source) { this.pause(); done(); } };
    source.connect(ctx.destination);
    source.start();
  }

  pause() {
    const source = this.player;
    if (source) {
      source.onended = null;
      source.stop();
      source.disconnect();
      source.buffer?.getChannelData(0).fill(0);
      this.player = undefined;
    }
  }

  discard() {
    this.closed = true;
    this.releaseMic();
    this.pause();
    this.samples.fill(0);
    void this.context?.close().catch(() => {});
    this.context = undefined;
  }
}
