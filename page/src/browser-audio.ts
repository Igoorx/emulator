export type BrowserAudioMessage = { type: "sogen_audio"; stream: number } & (
  | { pcm?: undefined }
  | {
      pcm: Uint8Array;
      sampleRate: number;
      channels: number;
      bits: number;
      isFloat: boolean;
    }
);

type AudioTrack = { output: GainNode; nextTime: number };

export class BrowserAudio {
  private context?: AudioContext;
  private tracks = new Map<number, AudioTrack>();
  private resume = () => {
    const context = this.context;
    if (context?.state === "suspended") {
      void context.resume().catch(() => {});
    }
  };

  play(message: BrowserAudioMessage) {
    const { stream, pcm } = message;
    if (!pcm) {
      this.tracks.get(stream)?.output.disconnect();
      this.tracks.delete(stream);
      return;
    }

    if (!this.context) {
      this.context = new AudioContext();
      window.addEventListener("pointerdown", this.resume);
      window.addEventListener("keydown", this.resume);
      this.resume();
    }
    const context = this.context;
    if (context.state !== "running") return;

    const { sampleRate, channels, bits, isFloat } = message;
    const sampleBytes = bits / 8;
    const frames = Math.floor(pcm.byteLength / (channels * sampleBytes));
    if (frames <= 0 || sampleRate < 3000 || sampleRate > 384000) return;

    let track = this.tracks.get(stream);
    if (!track) {
      track = { output: context.createGain(), nextTime: 0 };
      track.output.connect(context.destination);
      this.tracks.set(stream, track);
    }
    const now = context.currentTime;
    if (track.nextTime - now + frames / sampleRate > 0.25) return;

    const samples = new DataView(pcm.buffer, pcm.byteOffset, pcm.byteLength);
    const buffer = context.createBuffer(channels, frames, sampleRate);
    const readSample = isFloat
      ? (offset: number) => samples.getFloat32(offset, true)
      : bits === 32
        ? (offset: number) => samples.getInt32(offset, true) / 2147483648
        : bits === 16
          ? (offset: number) => samples.getInt16(offset, true) / 32768
          : (offset: number) => (samples.getUint8(offset) - 128) / 128;

    for (let channel = 0; channel < channels; ++channel) {
      const output = buffer.getChannelData(channel);
      for (let frame = 0; frame < frames; ++frame) {
        output[frame] = readSample((frame * channels + channel) * sampleBytes);
      }
    }

    const source = context.createBufferSource();
    source.buffer = buffer;
    source.connect(track.output);
    source.onended = () => source.disconnect();
    const start = track.nextTime > now ? track.nextTime : now + 0.06;
    source.start(start);
    track.nextTime = start + buffer.duration;
  }

  dispose() {
    window.removeEventListener("pointerdown", this.resume);
    window.removeEventListener("keydown", this.resume);
    this.tracks.clear();
    if (this.context) {
      void this.context.close().catch(() => {});
      this.context = undefined;
    }
  }
}
