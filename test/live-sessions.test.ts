import { describe, expect, it, vi } from 'vitest';

import type { LiveUpdates } from '../src/main/api';
import { handoffTarget } from '../src/main/agent';
import { LiveSessions, type SocketLike } from '../src/main/live-sessions';

const CONFIG: LiveUpdates = {
  protocol: 'pusher',
  key: 'app-key',
  host: 'signature.uplb.edu.ph',
  port: 443,
  scheme: 'https',
  channel: 'private-signature-agent.5b0e1e8a-7a8c-4c47-9d0e-3f6f3c1d2a90',
  event: 'hub-sessions.changed',
};

class FakeSocket implements SocketLike {
  readyState = 1;
  sent: Array<{ event: string; data: unknown }> = [];
  onopen: SocketLike['onopen'] = null;
  onmessage: SocketLike['onmessage'] = null;
  onclose: SocketLike['onclose'] = null;
  onerror: SocketLike['onerror'] = null;
  constructor(readonly url: string) {}
  send(data: string) {
    this.sent.push(JSON.parse(data));
  }
  close() {
    this.readyState = 3;
    this.onclose?.({});
  }
  receive(event: string, data: unknown, channel?: string) {
    this.onmessage?.({ data: JSON.stringify({ event, data: JSON.stringify(data), channel }) });
  }
}

function harness(config: LiveUpdates = CONFIG, opts: { allowInsecure?: boolean; events?: string[] } = {}) {
  const sockets: FakeSocket[] = [];
  const timers: Array<{ fn: () => void; ms: number }> = [];
  const authorize = vi.fn(async (socketId: string, channel: string) => `app-key:signed(${socketId}:${channel})`);
  const onChange = vi.fn();
  const live = new LiveSessions({
    config,
    authorize,
    onChange,
    events: opts.events,
    allowInsecure: opts.allowInsecure,
    socket: (url) => {
      const s = new FakeSocket(url);
      sockets.push(s);
      return s;
    },
    setTimer: (fn, ms) => {
      const t = { fn, ms };
      timers.push(t);
      return t;
    },
    clearTimer: (t) => {
      const i = timers.indexOf(t as (typeof timers)[number]);
      if (i >= 0) timers.splice(i, 1);
    },
  });
  return { live, sockets, timers, authorize, onChange };
}

const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

describe('live session updates (Pusher protocol)', () => {
  it('connects over wss, authorises its private channel and subscribes', async () => {
    const { live, sockets, authorize } = harness();
    expect(live.start()).toBe(true);
    expect(sockets[0].url).toBe('wss://signature.uplb.edu.ph:443/app/app-key?protocol=7&client=kukux-agent&version=1.0&flash=false');

    sockets[0].receive('pusher:connection_established', { socket_id: '123.456', activity_timeout: 30 });
    await flush();

    expect(authorize).toHaveBeenCalledWith('123.456', CONFIG.channel);
    expect(sockets[0].sent).toContainEqual({
      event: 'pusher:subscribe',
      data: { channel: CONFIG.channel, auth: `app-key:signed(123.456:${CONFIG.channel})` },
    });
  });

  it('re-reads the list on its event and once subscribed, and nothing else', async () => {
    const { live, sockets, onChange } = harness();
    live.start();
    sockets[0].receive('pusher_internal:subscription_succeeded', {}, CONFIG.channel);
    sockets[0].receive('hub-sessions.changed', { what: 'ended', sids: [] }, CONFIG.channel);
    sockets[0].receive('hub-sessions.changed', {}, 'private-signature-agent.someone-else');
    sockets[0].receive('other.event', {}, CONFIG.channel);

    expect(onChange).toHaveBeenCalledTimes(2);
  });

  it('also passes on the extra events it was given, by name', () => {
    const { live, sockets, onChange } = harness(CONFIG, { events: ['sign-requests.changed', 'apps.moved'] });
    live.start();
    sockets[0].receive('sign-requests.changed', { what: 'sign-requests.changed' }, CONFIG.channel);
    sockets[0].receive('apps.moved', {}, CONFIG.channel);
    sockets[0].receive('sign-requests.changed', {}, 'private-signature-agent.someone-else');
    sockets[0].receive('other.event', {}, CONFIG.channel);

    expect(onChange.mock.calls).toEqual([['sign-requests.changed'], ['apps.moved']]);
  });

  it('answers pings', () => {
    const { live, sockets } = harness();
    live.start();
    sockets[0].receive('pusher:ping', {});
    expect(sockets[0].sent).toContainEqual({ event: 'pusher:pong', data: {} });
  });

  it('reconnects with back-off after the socket drops, and stops for good on stop()', () => {
    const { live, sockets, timers } = harness();
    live.start();
    sockets[0].close();
    expect(timers.at(-1)!.ms).toBe(1000);
    timers.pop()!.fn();
    expect(sockets).toHaveLength(2);
    sockets[1].close();
    expect(timers.at(-1)!.ms).toBe(2000);

    live.stop();
    expect(timers).toHaveLength(0);
  });

  it('drops the socket when the server refuses the channel', async () => {
    const { live, sockets, authorize } = harness();
    authorize.mockRejectedValueOnce(new Error('forbidden_channel'));
    live.start();
    sockets[0].receive('pusher:connection_established', { socket_id: '1.2' });
    await flush();
    expect(sockets[0].readyState).toBe(3);
    expect(sockets[0].sent.some((m) => m.event === 'pusher:subscribe')).toBe(false);
  });

  it('refuses plain ws:// outside Developer mode, and odd configs', () => {
    expect(LiveSessions.url({ ...CONFIG, scheme: 'http' })).toBeNull();
    expect(LiveSessions.url({ ...CONFIG, scheme: 'http', port: 8080 }, true)).toBe(
      'ws://signature.uplb.edu.ph:8080/app/app-key?protocol=7&client=kukux-agent&version=1.0&flash=false',
    );
    expect(LiveSessions.url({ ...CONFIG, channel: 'public-channel' })).toBeNull();
    expect(LiveSessions.url({ ...CONFIG, host: 'evil.example/path?' })).toBeNull();
    expect(LiveSessions.url({ ...CONFIG, protocol: 'other' as 'pusher' })).toBeNull();
  });
});

describe('the "Open in browser" link', () => {
  const origin = 'https://signature.uplb.edu.ph';

  it('opens only links on the paired origin', () => {
    expect(handoffTarget(origin, `${origin}/signature/hub/handoff/abc`)).toBe(`${origin}/signature/hub/handoff/abc`);
    expect(handoffTarget(origin, 'https://signature.uplb.edu.ph.evil.example/x')).toBeNull();
    expect(handoffTarget(origin, 'http://signature.uplb.edu.ph/signature/hub/handoff/abc')).toBeNull();
    expect(handoffTarget(origin, 'https://signature.uplb.edu.ph:8443/x')).toBeNull();
    expect(handoffTarget(origin, 'https://user:pw@signature.uplb.edu.ph/x')).toBeNull();
    expect(handoffTarget(origin, 'javascript:alert(1)')).toBeNull();
    expect(handoffTarget(origin, undefined)).toBeNull();
  });

  it('allows a Developer mode http origin only when paired over http', () => {
    expect(handoffTarget('http://192.168.1.20:8000', 'http://192.168.1.20:8000/signature/hub/handoff/abc')).not.toBeNull();
  });
});
