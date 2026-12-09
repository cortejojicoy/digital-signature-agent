// Live updates of this computer's browser sessions (package docs/hub/sessions.md,
// "Agent endpoints"). A minimal Pusher-protocol client, enough for one private
// channel on Laravel Reverb or Pusher:
//
//   connect → pusher:connection_established {socket_id}
//           → POST /signature/agent/broadcasting/auth (bearer + request proof)
//           → pusher:subscribe {channel, auth}
//   then the server's event on that channel → onChange()
//
// Only a nudge: on any event the agent re-reads the session list (or, for
// sign-requests.changed and apps.moved, the "To sign" list) from the server,
// so nothing here is trusted beyond "something changed". If the
// socket can't be kept up, the agent's periodic refresh still catches up.
import type { LiveUpdates } from './api';

/** The parts of the WebSocket API used here (the global one in Node 22+ and Electron). */
export interface SocketLike {
  readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onclose: ((event: unknown) => void) | null;
  onerror: ((event: unknown) => void) | null;
}

export type SocketFactory = (url: string) => SocketLike;

export interface LiveSessionsOptions {
  config: LiveUpdates;
  /** Signs the subscription: returns the `auth` string from the server. */
  authorize(socketId: string, channel: string): Promise<string>;
  /**
   * The channel's event arrived (`event`: its name), or the subscription
   * (re)started (no event: re-read everything).
   */
  onChange(event?: string): void;
  /** More events on the same channel, e.g. sign-requests.changed (send-for-signature-plan.md §4). */
  events?: string[];
  /** Plain ws:// is allowed only where plain http:// is (Developer mode). */
  allowInsecure?: boolean;
  socket?: SocketFactory;
  /** For tests. */
  setTimer?: (fn: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
}

const OPEN = 1;
const MAX_BACKOFF_MS = 60_000;
const DEFAULT_ACTIVITY_S = 120;

export class LiveSessions {
  private socket: SocketLike | null = null;
  private stopped = false;
  private attempts = 0;
  private reconnectTimer: unknown = null;
  private pingTimer: unknown = null;
  private readonly setTimer: (fn: () => void, ms: number) => unknown;
  private readonly clearTimer: (handle: unknown) => void;

  constructor(private readonly options: LiveSessionsOptions) {
    this.setTimer = options.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
    this.clearTimer = options.clearTimer ?? ((handle) => clearTimeout(handle as ReturnType<typeof setTimeout>));
  }

  /** The socket URL, or null when the config isn't one this agent will connect to. */
  static url(config: LiveUpdates, allowInsecure = false): string | null {
    if (config?.protocol !== 'pusher') return null;
    if (typeof config.key !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(config.key)) return null;
    if (typeof config.host !== 'string' || !/^[A-Za-z0-9.-]{1,253}$/.test(config.host)) return null;
    if (typeof config.channel !== 'string' || !config.channel.startsWith('private-')) return null;
    const secure = config.scheme === 'https';
    if (!secure && !(config.scheme === 'http' && allowInsecure)) return null;
    const port = Number(config.port);
    const portPart = Number.isInteger(port) && port > 0 && port < 65536 ? `:${port}` : '';
    return `${secure ? 'wss' : 'ws'}://${config.host}${portPart}/app/${config.key}?protocol=7&client=kukux-agent&version=1.0&flash=false`;
  }

  /** Same server, same channel: no need to reconnect. */
  sameAs(config: LiveUpdates): boolean {
    return JSON.stringify(config) === JSON.stringify(this.options.config);
  }

  start(): boolean {
    const url = LiveSessions.url(this.options.config, this.options.allowInsecure);
    if (!url) return false;
    this.stopped = false;
    this.connect(url);
    return true;
  }

  stop(): void {
    this.stopped = true;
    if (this.reconnectTimer) this.clearTimer(this.reconnectTimer);
    if (this.pingTimer) this.clearTimer(this.pingTimer);
    this.reconnectTimer = this.pingTimer = null;
    const socket = this.socket;
    this.socket = null;
    try {
      socket?.close(1000, 'stopped');
    } catch {
      // already closed
    }
  }

  private connect(url: string): void {
    let socket: SocketLike;
    try {
      socket = (this.options.socket ?? defaultSocket)(url);
    } catch {
      this.scheduleReconnect(url);
      return;
    }
    this.socket = socket;
    socket.onmessage = (event) => void this.receive(socket, event.data);
    socket.onclose = () => {
      if (this.socket !== socket) return;
      this.socket = null;
      if (this.pingTimer) this.clearTimer(this.pingTimer);
      this.pingTimer = null;
      this.scheduleReconnect(url);
    };
    socket.onerror = () => {
      // onclose follows.
    };
  }

  private scheduleReconnect(url: string): void {
    if (this.stopped) return;
    const delay = Math.min(1000 * 2 ** this.attempts, MAX_BACKOFF_MS);
    this.attempts++;
    this.reconnectTimer = this.setTimer(() => {
      this.reconnectTimer = null;
      if (!this.stopped) this.connect(url);
    }, delay);
  }

  private async receive(socket: SocketLike, raw: unknown): Promise<void> {
    let message: { event?: unknown; data?: unknown; channel?: unknown };
    try {
      message = JSON.parse(String(raw));
    } catch {
      return;
    }
    const data = typeof message.data === 'string' ? safeParse(message.data) : message.data;
    const { config } = this.options;

    switch (message.event) {
      case 'pusher:connection_established': {
        const socketId = (data as { socket_id?: unknown } | null)?.socket_id;
        if (typeof socketId !== 'string') return socket.close();
        const activity = Number((data as { activity_timeout?: unknown }).activity_timeout) || DEFAULT_ACTIVITY_S;
        this.keepAlive(socket, Math.min(activity, DEFAULT_ACTIVITY_S));
        let auth: string;
        try {
          auth = await this.options.authorize(socketId, config.channel);
        } catch {
          // Refused or unreachable: drop this socket and try again later.
          return socket.close();
        }
        if (this.socket !== socket || socket.readyState !== OPEN) return;
        socket.send(JSON.stringify({ event: 'pusher:subscribe', data: { channel: config.channel, auth } }));
        return;
      }
      case 'pusher_internal:subscription_succeeded':
        if (message.channel === config.channel) {
          this.attempts = 0;
          // Anything that changed while disconnected.
          this.options.onChange();
        }
        return;
      case 'pusher:ping':
        if (socket.readyState === OPEN) socket.send(JSON.stringify({ event: 'pusher:pong', data: {} }));
        return;
      case 'pusher:error':
        return;
      default:
        if (message.channel !== config.channel || typeof message.event !== 'string') return;
        if (message.event === config.event || this.options.events?.includes(message.event)) this.options.onChange(message.event);
    }
  }

  private keepAlive(socket: SocketLike, seconds: number): void {
    if (this.pingTimer) this.clearTimer(this.pingTimer);
    const tick = () => {
      if (this.socket !== socket || socket.readyState !== OPEN) return;
      socket.send(JSON.stringify({ event: 'pusher:ping', data: {} }));
      this.pingTimer = this.setTimer(tick, seconds * 1000);
    };
    this.pingTimer = this.setTimer(tick, seconds * 1000);
  }
}

function safeParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function defaultSocket(url: string): SocketLike {
  const Impl = (globalThis as { WebSocket?: new (url: string) => SocketLike }).WebSocket;
  if (!Impl) throw new Error('WebSocket is not available');
  return new Impl(url);
}
