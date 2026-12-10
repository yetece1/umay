// One native port: strict request/response with a timeout. Touches no browser
// globals; the port is injected.

import { parseReply, type Reply } from "./wire.ts";

export interface PortLike {
  postMessage(m: unknown): void;
  disconnect(): void;
  onMessage: { addListener(f: (m: unknown) => void): void };
  onDisconnect: { addListener(f: () => void): void };
}

export class Unreachable extends Error {
  constructor(message = "native host unreachable") {
    super(message);
    this.name = "Unreachable";
  }
}

export class Session {
  #port: PortLike;
  #timeoutMs: number;
  #dead = false;
  #pending: { resolve: (r: Reply) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> } | null =
    null;

  constructor(port: PortLike, timeoutMs = 10_000) {
    this.#port = port;
    this.#timeoutMs = timeoutMs;
    port.onMessage.addListener((m) => this.#onMessage(m));
    port.onDisconnect.addListener(() => this.#fail(new Unreachable("native host disconnected"), false));
  }

  call(req: object): Promise<Reply> {
    if (this.#dead) return Promise.reject(new Unreachable());
    if (this.#pending) return Promise.reject(new Error("a request is already in flight"));
    return new Promise<Reply>((resolve, reject) => {
      const timer = setTimeout(() => this.#fail(new Unreachable("native host timed out"), true), this.#timeoutMs);
      this.#pending = { resolve, reject, timer };
      try {
        this.#port.postMessage(req);
      } catch {
        this.#fail(new Unreachable("native host unreachable"), true);
      }
    });
  }

  close(): void {
    this.#fail(new Unreachable("session closed"), true);
  }

  #onMessage(m: unknown): void {
    const p = this.#pending;
    if (!p) return;
    const reply = parseReply(m);
    if (!reply) {
      this.#fail(new Unreachable("unparseable reply"), true);
      return;
    }
    clearTimeout(p.timer);
    this.#pending = null;
    p.resolve(reply);
  }

  #fail(err: Error, disconnect: boolean): void {
    const wasDead = this.#dead;
    this.#dead = true;
    const p = this.#pending;
    this.#pending = null;
    if (p) {
      clearTimeout(p.timer);
      p.reject(err);
    }
    if (disconnect && !wasDead) {
      try {
        this.#port.disconnect();
      } catch {
        // already gone
      }
    }
  }
}
