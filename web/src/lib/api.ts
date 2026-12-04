import { useEffect, useState } from "react";

// The control API refuses state-changing requests without this header
// (CSRF guard) and accepts an optional bearer token when the server was
// started behind INDAGO_API_TOKEN.
const CLIENT_HEADER = "X-Indago-Client";
const CLIENT_VALUE = "ui";
const TOKEN_KEY = "indago.token";

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export function getToken(): string {
  return localStorage.getItem(TOKEN_KEY) ?? "";
}

export function setToken(token: string) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
  // A new token may turn a 401-failing live stream into a working one (or
  // vice versa): reconnect with the new credentials.
  liveEvents.reconnect();
}

function authHeaders(): Record<string, string> {
  const headers: Record<string, string> = { [CLIENT_HEADER]: CLIENT_VALUE };
  const token = getToken();
  if (token) headers["Authorization"] = `Bearer ${token}`;
  return headers;
}

export async function apiResponse(
  path: string,
  init: { method?: string; body?: unknown; signal?: AbortSignal } = {},
): Promise<Response> {
  const headers = authHeaders();
  if (init.body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, {
    method: init.method ?? "GET",
    headers,
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
    signal: init.signal,
  });
  if (res.ok) return res;
  const data = await res.json().catch(() => null);
  const message = data && typeof data === "object" && "error" in data
    ? String(data.error)
    : `HTTP ${res.status}`;
  throw new ApiError(message, res.status);
}

export async function api<T>(
  path: string,
  init: { method?: string; body?: unknown } = {},
): Promise<T> {
  const text = await (await apiResponse(path, init)).text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  return data as T;
}

export function refreshAll() {
  window.dispatchEvent(new Event("indago:refresh"));
}

export interface AsyncState<T> {
  data?: T;
  error?: string;
  loading: boolean;
}

// --- live updates (Server-Sent Events) ---------------------------------
//
// One shared, reference-counted connection to GET /api/events serves every
// polling hook on the page. It uses fetch() + ReadableStream rather than
// EventSource so the CSRF client header and the bearer token travel as real
// headers (EventSource cannot set headers, and the server never accepts a
// token from the query string). The stream only says "something changed";
// hooks re-fetch through the normal endpoints, so polling stays the source
// of truth and the stream is purely an accelerator.

const EVENTS_PATH = "/api/events";
const SSE_RETRY_MIN_MS = 1000;
const SSE_RETRY_MAX_MS = 30000;

interface LiveSubscriber {
  onUpdate: () => void;
  onStatus: (connected: boolean) => void;
}

class LiveEvents {
  private subs = new Set<LiveSubscriber>();
  private abort: AbortController | null = null;
  private retryTimer: number | undefined;
  private retryMs = SSE_RETRY_MIN_MS;
  private _connected = false;

  get connected(): boolean {
    return this._connected;
  }

  subscribe(sub: LiveSubscriber): () => void {
    this.subs.add(sub);
    if (this.subs.size === 1) this.start();
    return () => {
      this.subs.delete(sub);
      if (this.subs.size === 0) this.stop();
    };
  }

  /** Drop the current connection (if any) and reconnect immediately. */
  reconnect() {
    if (this.subs.size === 0) return;
    this.stop();
    this.retryMs = SSE_RETRY_MIN_MS;
    this.start();
  }

  private setConnected(v: boolean) {
    if (this._connected === v) return;
    this._connected = v;
    for (const s of [...this.subs]) s.onStatus(v);
  }

  private emitUpdate() {
    for (const s of [...this.subs]) s.onUpdate();
  }

  private start() {
    if (this.abort || this.subs.size === 0) return;
    if (typeof fetch !== "function" || typeof TextDecoder === "undefined") return;
    window.clearTimeout(this.retryTimer);
    this.retryTimer = undefined;
    const ctrl = new AbortController();
    this.abort = ctrl;
    void this.run(ctrl);
  }

  private stop() {
    window.clearTimeout(this.retryTimer);
    this.retryTimer = undefined;
    const ctrl = this.abort;
    this.abort = null;
    ctrl?.abort();
    this.setConnected(false);
  }

  private async run(ctrl: AbortController) {
    try {
      const res = await fetch(EVENTS_PATH, {
        headers: { ...authHeaders(), Accept: "text/event-stream" },
        cache: "no-store",
        signal: ctrl.signal,
      });
      const type = res.headers.get("Content-Type") ?? "";
      if (!res.ok || !res.body || !type.startsWith("text/event-stream")) {
        throw new Error(`events: HTTP ${res.status}`);
      }
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true }).replace(/\r\n?/g, "\n");
        let idx: number;
        while ((idx = buf.indexOf("\n\n")) >= 0) {
          const block = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          this.handleBlock(block);
        }
      }
      throw new Error("events: stream closed");
    } catch {
      if (this.abort !== ctrl) return; // stopped deliberately
      this.abort = null;
      this.setConnected(false);
      this.scheduleRetry();
    }
  }

  private handleBlock(block: string) {
    let event = "message";
    for (const line of block.split("\n")) {
      if (line.startsWith("event:")) event = line.slice(6).trim();
    }
    if (event === "ready") {
      this.retryMs = SSE_RETRY_MIN_MS;
      this.setConnected(true);
    } else if (event === "update") {
      this.setConnected(true);
      this.emitUpdate();
    }
  }

  private scheduleRetry() {
    if (this.subs.size === 0) return;
    const delay = this.retryMs;
    this.retryMs = Math.min(this.retryMs * 2, SSE_RETRY_MAX_MS);
    this.retryTimer = window.setTimeout(() => {
      this.retryTimer = undefined;
      this.start();
    }, delay);
  }
}

const liveEvents = new LiveEvents();

function isHidden(): boolean {
  return typeof document !== "undefined" && document.visibilityState === "hidden";
}

/**
 * Read one API path, re-running on deps, on global refresh, and on an interval.
 *
 * With pollMs > 0 the hook also subscribes to the shared live-update stream:
 * an SSE "update" refreshes immediately, and while the stream is connected the
 * interval backs off to a safety net (max(pollMs * 4, 15s)). Polling pauses
 * while the tab is hidden and refreshes as soon as it is visible again.
 */
export function useApi<T>(path: string | null, deps: unknown[] = [], pollMs = 0): AsyncState<T> {
  const [state, setState] = useState<AsyncState<T>>({ loading: Boolean(path) });
  const [tick, setTick] = useState(0);
  const [live, setLive] = useState(false);

  useEffect(() => {
    const onRefresh = () => setTick((t) => t + 1);
    window.addEventListener("indago:refresh", onRefresh);
    return () => window.removeEventListener("indago:refresh", onRefresh);
  }, []);

  useEffect(() => {
    if (!pollMs) return;
    setLive(liveEvents.connected);
    return liveEvents.subscribe({
      onUpdate: () => {
        if (!isHidden()) setTick((t) => t + 1);
      },
      onStatus: setLive,
    });
  }, [pollMs]);

  useEffect(() => {
    if (!pollMs) return;
    const every = live ? Math.max(pollMs * 4, 15000) : pollMs;
    let id: number | undefined;
    const startTimer = () => {
      if (id === undefined && !isHidden()) {
        id = window.setInterval(() => setTick((t) => t + 1), every);
      }
    };
    const stopTimer = () => {
      if (id !== undefined) window.clearInterval(id);
      id = undefined;
    };
    const onVisibility = () => {
      if (isHidden()) {
        stopTimer();
      } else {
        setTick((t) => t + 1);
        startTimer();
      }
    };
    startTimer();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stopTimer();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [pollMs, live]);

  useEffect(() => {
    if (!path) {
      setState({ loading: false });
      return;
    }
    let alive = true;
    setState((prev) => ({ ...prev, loading: true, error: undefined }));
    api<T>(path)
      .then((data) => alive && setState({ data, loading: false }))
      .catch((err: Error) => alive && setState({ error: err.message, loading: false }));
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, tick, ...deps]);

  return state;
}
