import { useCallback, useEffect, useState } from 'react';

import type { CardReadersView, InputMonitoringView } from '../../shared/ipc';
import { Icon } from '../icons';
import { Button, Hint, IconButton, Notice, PageHeader } from '../ui';

const POLL_MS = 3000;
// While macOS's permission is being allowed: how often to look for the answer.
const PERMISSION_POLL_MS = 1000;

/** The readers plugged in now, refreshed every few seconds while mounted. */
export function useCardReaders(): CardReadersView | null {
  const [view, setView] = useState<CardReadersView | null>(null);
  useEffect(() => {
    let live = true;
    const refresh = () => void window.agent.getCardReaders().then((v) => live && setView(v));
    refresh();
    const timer = setInterval(refresh, POLL_MS);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, []);
  return view;
}

/** "1 connected", "No reader", or why listing failed: the Tools row's line. */
export function cardReaderSummary(view: CardReadersView): string {
  if (view.error) return view.error;
  if (view.permission) return 'Needs your permission';
  const plugged = view.readers.length;
  if (plugged > 0) return `${plugged} connected`;
  return view.keyboardReaders.length > 0 ? 'Not plugged in' : 'No reader';
}

// ID card readers (rfid-uplb-binding-plan.html), opened from the status
// screen's Tools row. Smart-card (PC/SC) readers need no set-up.
// Keyboard-type readers type the card number like a keyboard, so the agent
// only listens to ones set up here.
export function CardReaderSettingsView({ onBack }: { onBack: () => void }) {
  const [view, setView] = useState<CardReadersView | null>(null);
  // Set-up of a keyboard-type reader: allow macOS's Input Monitoring if needed, then tap a card.
  const [phase, setPhase] = useState<'idle' | 'permission' | 'identifying'>('idle');
  const [permission, setPermission] = useState<InputMonitoringView | null>(null);
  // Allowed during this set-up: macOS may want the agent reopened before it hears the reader.
  const [justAllowed, setJustAllowed] = useState(false);
  const [note, setNote] = useState<{ tone: 'error' | 'info'; text: string } | null>(null);

  const refresh = useCallback(() => {
    void window.agent.getCardReaders().then(setView);
  }, []);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, POLL_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  // Leaving mid set-up stops the wait.
  useEffect(() => () => void window.agent.cancelIdentifyKeyboardReader(), []);

  const identify = useCallback(async () => {
    setNote(null);
    setPhase('identifying');
    const result = await window.agent.identifyKeyboardReader();
    if (!result.ok && result.code === 'permission') {
      setPermission(await window.agent.allowInputMonitoring());
      setPhase('permission');
      return;
    }
    setPhase('idle');
    if (result.ok) setNote({ tone: 'info', text: `${result.reader.name} is set up.` });
    else if (result.code === 'timeout' && justAllowed) {
      setNote({ tone: 'error', text: `${result.error} If macOS offered to quit and reopen the agent, do that, then set up again.` });
    } else if (result.code !== 'cancelled') setNote({ tone: 'error', text: result.error });
    refresh();
  }, [justAllowed, refresh]);

  // Plug and play as far as macOS allows: the system prompt the first time,
  // System Settings opened at the switch after that, and the set-up goes on
  // by itself once it's allowed.
  const setUp = async () => {
    setNote(null);
    const current = await window.agent.getInputMonitoring();
    if (current.state === 'granted' || current.state === 'not_needed') {
      void identify();
      return;
    }
    setPermission(current);
    setPhase('permission');
    setPermission(await window.agent.allowInputMonitoring());
  };

  useEffect(() => {
    if (phase !== 'permission') return;
    const timer = setInterval(() => {
      void window.agent.getInputMonitoring().then((p) => {
        setPermission(p);
        if (p.state === 'granted' || p.state === 'not_needed') {
          setJustAllowed(true);
          void identify();
        }
      });
    }, PERMISSION_POLL_MS);
    return () => clearInterval(timer);
  }, [phase, identify]);

  const remove = (id: string) => void window.agent.removeKeyboardReader(id).then(refresh);

  const smartCard = view?.readers.filter((r) => r.transport === 'pcsc') ?? [];

  return (
    <main className="page">
      <PageHeader title="Card reader" sub="For signing with your ID card." onBack={onBack} />

      {view?.error && (
        <Notice tone="error" role="alert">
          {view.error}
        </Notice>
      )}

      <section className="card page-fill" aria-labelledby="smart-card-title" aria-busy={view === null}>
        <h2 id="smart-card-title" className="card-label">
          Smart-card readers
        </h2>
        {smartCard.length > 0 ? (
          <ul className="reader-list">
            {smartCard.map((r) => (
              <li key={r.id}>
                <span className="tile tile-xs tile-neutral">
                  <Icon name="idCard" />
                </span>
                <span className="grow">
                  <span className="title">{r.name}</span>
                  <span className="sub">Plugged in · ready</span>
                </span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="sub">{view === null ? 'Looking for readers…' : 'None plugged in. Plug in a contactless reader; it works without set-up.'}</p>
        )}

        <h2 className="card-label divider-top">Keyboard-type readers</h2>
        {view && view.detected.length > 0 && (
          // Card readers by their id or name: they work as soon as they're plugged in.
          <ul className="reader-list">
            {view.detected.map((id) => (
              <li key={id}>
                <span className="tile tile-xs tile-neutral">
                  <Icon name="idCard" />
                </span>
                <span className="grow">
                  <span className="title">{view.readers.find((r) => r.id === id)?.name ?? `Keyboard-type reader (${id})`}</span>
                  <span className="sub">{view.permission ? 'Plugged in · needs your permission' : 'Plugged in · ready, no set-up needed'}</span>
                </span>
              </li>
            ))}
          </ul>
        )}
        {view?.permission && phase === 'idle' && (
          <AllowInputMonitoring
            permission={{ state: view.permission.firstTime ? 'unknown' : 'denied', appName: view.permission.appName }}
            onAllow={() => void window.agent.allowInputMonitoring().then(refresh)}
          />
        )}
        {view && view.keyboardReaders.length > 0 && (
          <ul className="reader-list">
            {view.keyboardReaders.map((id) => {
              const plugged = view.readers.find((r) => r.id === id && r.transport === 'hid_wedge');
              return (
                <li key={id}>
                  <span className="grow">
                    <span className="title">{plugged?.name ?? `Keyboard-type reader (${id})`}</span>
                    <span className="sub">{plugged ? 'Plugged in' : 'Not plugged in'}</span>
                  </span>
                  <IconButton icon="trash" label="Remove this reader" onClick={() => remove(id)} />
                </li>
              );
            })}
          </ul>
        )}
        {phase === 'permission' && permission && (
          <AllowInputMonitoring permission={permission} onAllow={() => void window.agent.allowInputMonitoring()} onCancel={() => setPhase('idle')} />
        )}
        {phase === 'identifying' && (
          <>
            <Hint>{justAllowed ? 'Allowed. ' : ''}Tap any card on the keyboard-type reader now.</Hint>
            <Button icon="x" onClick={() => void window.agent.cancelIdentifyKeyboardReader()}>
              Cancel
            </Button>
          </>
        )}
        {phase === 'idle' && (
          <>
            <p className="sub">
              {view && view.detected.length > 0
                ? 'Another reader that types the card number? Set it up by tapping a card on it.'
                : 'A reader that types the card number like a keyboard. Most are found as soon as they’re plugged in; if yours isn’t, set it up.'}
            </p>
            <Button icon="plus" onClick={() => void setUp()}>
              Set up keyboard-type reader
            </Button>
          </>
        )}
        {note && (
          <Notice tone={note.tone} role={note.tone === 'error' ? 'alert' : 'status'}>
            {note.text}
          </Notice>
        )}
      </section>
    </main>
  );
}

/**
 * macOS asks for Input Monitoring before an app may read a keyboard-type
 * reader. The first time the system prompt is up; after that System Settings
 * opens at the list. Either way the set-up carries on by itself once allowed.
 */
function AllowInputMonitoring({
  permission,
  onAllow,
  onCancel,
}: {
  permission: InputMonitoringView;
  onAllow: () => void;
  onCancel?: () => void;
}) {
  const firstTime = permission.state === 'unknown';
  // After Allow / Open Settings: macOS applies the switch when the agent starts.
  const [asked, setAsked] = useState(false);
  return (
    <Notice
      tone="info"
      role="status"
      actions={
        <>
          {asked ? (
            <Button size="sm" variant="primary" icon="refresh" onClick={() => void window.agent.restartAgent()}>
              Restart agent
            </Button>
          ) : (
            <Button
              size="sm"
              variant="primary"
              icon="external"
              onClick={() => {
                setAsked(true);
                onAllow();
              }}
            >
              {firstTime ? 'Allow' : 'Open Settings'}
            </Button>
          )}
          {asked && (
            <Button size="sm" icon="external" onClick={onAllow}>
              Open Settings again
            </Button>
          )}
          {onCancel && (
            <Button size="sm" icon="x" onClick={onCancel}>
              Cancel
            </Button>
          )}
        </>
      }
    >
      <strong>Allow keyboard-type readers.</strong>{' '}
      {firstTime && !onCancel ? (
        <>
          Choose <strong>Allow</strong>, then <strong>Open System Settings</strong> when macOS asks, and turn on{' '}
          <strong>{permission.appName}</strong>.
        </>
      ) : firstTime ? (
        <>
          macOS is asking: choose <strong>Open System Settings</strong>, then turn on <strong>{permission.appName}</strong>.
        </>
      ) : (
        <>
          In <strong>Input Monitoring</strong>, turn on <strong>{permission.appName}</strong>.
        </>
      )}{' '}
      {asked ? 'Turned it on? Restart the agent so macOS applies it.' : onCancel ? 'The set-up carries on by itself.' : 'Then it’s ready.'}
    </Notice>
  );
}
