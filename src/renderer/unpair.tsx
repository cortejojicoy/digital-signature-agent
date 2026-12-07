// Unpairing asks the server first. If it can't be reached, nothing changes
// until the user decides (one-computer-per-account-plan.md §7.1): remove the
// signature here anyway, with the revoke queued, or keep the pairing.
//
// The server side follows an unpair through (agent-window-and-unpair-sync-plan.md B2):
// the computer is revoked there, the unpair is audited, and requests waiting
// for this computer are cancelled. ConfirmUnpair says so before it happens.
import { useEffect, useRef, useState, type ReactNode } from 'react';

import { Button, Notice } from './ui';

interface Offline {
  serverId: string;
  serverName: string;
}

export function useUnpair(onChanged?: () => void) {
  const [busy, setBusy] = useState<string | null>(null);
  const [offline, setOffline] = useState<Offline | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const run = async (serverId: string, mode: 'ask' | 'remove', serverName?: string): Promise<boolean> => {
    setBusy(serverId);
    setNote(null);
    try {
      const result = await window.agent.unpair(serverId, { offline: mode });
      if (result.status === 'unreachable') {
        setOffline({ serverId, serverName: result.serverName });
        return false;
      }
      setOffline(null);
      if (result.status === 'removed_locally') {
        setNote(`Removed here. ${serverName ?? 'The app'} will be told once it's reachable.`);
      } else if (serverName) {
        setNote(`Unpaired from ${serverName}.`);
      }
      return true;
    } finally {
      setBusy(null);
      onChanged?.();
    }
  };

  return {
    busy,
    offline,
    note,
    /** Resolves true once the pairing is gone from this computer. `serverName` words the note. */
    unpair: (serverId: string, serverName?: string) => run(serverId, 'ask', serverName),
    removeAnyway: () => (offline ? run(offline.serverId, 'remove', offline.serverName) : Promise.resolve(false)),
    keep: () => setOffline(null),
  };
}

/**
 * A prompt that opens inside the paired-apps list, which scrolls: bring it
 * into view and put focus on its first (safe) button.
 */
function Revealed({ children }: { children: ReactNode }) {
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    box.current?.scrollIntoView({ block: 'nearest' });
    box.current?.querySelector<HTMLButtonElement>('button')?.focus({ preventScroll: true });
  }, []);
  return <div ref={box}>{children}</div>;
}

export function OfflinePrompt({
  serverName,
  busy,
  onRemove,
  onKeep,
}: {
  serverName: string;
  busy: boolean;
  onRemove: () => void;
  onKeep: () => void;
}) {
  return (
    <Revealed>
      <Notice
        tone="warning"
        role="alertdialog"
        actions={
          <>
            <Button size="sm" icon="x" disabled={busy} onClick={onKeep}>
              Keep
            </Button>
            <Button size="sm" variant="primary" icon="unlink" disabled={busy} onClick={onRemove}>
              {busy ? 'Removing…' : 'Remove anyway'}
            </Button>
          </>
        }
      >
        <strong>Can't reach {serverName}.</strong> Remove it here anyway? It stays listed on {serverName} until it reconnects.
      </Notice>
    </Revealed>
  );
}

/** Before an unpair: what it does on the app's side too. */
export function ConfirmUnpair({
  serverName,
  userName,
  browsers = 0,
  busy,
  onUnpair,
  onKeep,
}: {
  serverName: string;
  userName: string;
  /** Browsers this computer signed in to there: unpairing signs them out. */
  browsers?: number;
  busy: boolean;
  onUnpair: () => void;
  onKeep: () => void;
}) {
  return (
    <Revealed>
      <Notice
        tone="warning"
        role="alertdialog"
        actions={
          <>
            <Button size="sm" icon="x" disabled={busy} onClick={onKeep}>
              Keep
            </Button>
            <Button size="sm" variant="primary" icon="unlink" disabled={busy} onClick={onUnpair}>
              {busy ? 'Unpairing…' : 'Unpair'}
            </Button>
          </>
        }
      >
        <strong>Unpair {serverName}?</strong> This computer stops signing{userName ? ` for ${userName}` : ''} on {serverName}. Requests
        waiting for this computer are cancelled
        {browsers > 0 ? `, and ${browsers === 1 ? 'the browser' : `the ${browsers} browsers`} it signed in to ${browsers === 1 ? 'is' : 'are'} signed out` : ''}.
      </Notice>
    </Revealed>
  );
}
