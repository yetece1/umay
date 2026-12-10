// Hand-written declarations of the browser APIs the extension uses. No
// @types/chrome, no polyfill; later tasks extend this file.

interface ExtEvent<F extends (...a: never[]) => unknown> {
  addListener(f: F): void;
}

interface ExtMessageSender {
  id?: string;
  url?: string;
}

interface ExtPort {
  postMessage(m: unknown): void;
  disconnect(): void;
  onMessage: ExtEvent<(m: unknown) => void>;
  onDisconnect: ExtEvent<() => void>;
}

interface ExtRuntime {
  readonly id: string;
  getURL(path: string): string;
  sendMessage(message: unknown): Promise<unknown>;
  connectNative(host: string): ExtPort;
  onMessage: ExtEvent<
    (message: unknown, sender: ExtMessageSender, sendResponse: (response: unknown) => void) => boolean | undefined
  >;
}

interface ExtTab {
  id?: number;
  url?: string;
}

interface ExtApi {
  readonly runtime: ExtRuntime;
  readonly tabs: {
    create(p: { url: string }): Promise<ExtTab>;
    query(q: { active: boolean; currentWindow?: boolean; lastFocusedWindow?: boolean }): Promise<ExtTab[]>;
  };
  readonly scripting: {
    executeScript(injection: {
      target: { tabId: number; frameIds: number[] };
      func: (...args: never[]) => unknown;
      args: unknown[];
    }): Promise<{ frameId: number; result?: unknown }[]>;
  };
  readonly storage: {
    readonly local: {
      get(key: string): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove(key: string): Promise<void>;
    };
  };
}

declare var browser: ExtApi | undefined;
declare var chrome: ExtApi | undefined;
