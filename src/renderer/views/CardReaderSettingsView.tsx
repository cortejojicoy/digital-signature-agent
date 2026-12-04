import { useCallback, useEffect, useState } from 'react';

import type { CardReadersView } from '../../shared/ipc';
import { Icon } from '../icons';
import { Button, Hint, IconButton, Notice, PageHeader } from '../ui';

const POLL_MS = 3000;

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
  const [identifying, setIdentifying] = useState(false);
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

  const identify = async () => {
    setNote(null);
    setIdentifying(true);
    const result = await window.agent.identifyKeyboardReader();
    setIdentifying(false);
    if (result.ok) setNote({ tone: 'info', text: `${result.reader.name} is set up.` });
    else if (result.code !== 'cancelled') setNote({ tone: 'error', text: result.error });
    refresh();
  };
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
        {identifying ? (
          <>
            <Hint>Tap any card on the keyboard-type reader now.</Hint>
            <Button icon="x" onClick={() => void window.agent.cancelIdentifyKeyboardReader()}>
              Cancel
            </Button>
          </>
        ) : (
          <>
            <p className="sub">A reader that types the card number like a keyboard. Set it up so the agent knows it.</p>
            <Button icon="plus" onClick={() => void identify()}>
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
