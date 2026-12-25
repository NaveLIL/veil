// Run at the AudioContext rate. Transfer at most 64 ms of mono PCM per packet.
class VoiceCapture extends AudioWorkletProcessor {
  buffer = new Int16Array(1024);
  used = 0;
  remaining = 120 * sampleRate;
  constructor() {
    super();
    this.port.onmessage = () => { this.remaining = 0; this.flush(); };
  }
  flush() {
    this.port.postMessage({ samples: this.buffer.subarray(0, this.used), done: !this.remaining });
    this.buffer.fill(0);
    this.used = 0;
  }
  process(inputs) {
    const channel = inputs[0]?.[0];
    if (channel) for (const sample of channel) {
      if (!this.remaining) break;
      this.buffer[this.used++] = Math.round(Math.max(-1, Math.min(sample, 1)) * 32767);
      if (!--this.remaining || this.used === this.buffer.length) this.flush();
    }
    // Output stays silent, including when monitoring through speakers.
    return this.remaining > 0;
  }
}
registerProcessor("veil-voice", VoiceCapture);
