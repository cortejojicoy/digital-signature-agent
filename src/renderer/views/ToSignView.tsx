import { useCallback, useEffect, useState } from 'react';

import type { SignRequestView } from '../../shared/ipc';
import { Icon } from '../icons';
import { Button, Notice, PageHeader } from '../ui';

/** Everything waiting on this computer's accounts, kept current while mounted. */
export function useSignRequests(): SignRequestView[] | null {
  const [list, setList] = useState<SignRequestView[] | null>(null);
  useEffect(() => {
    let live = true;
    const refresh = () => void window.agent.getSignRequests().then((l) => live && setList(l));
    refresh();
    const off = window.agent.onSignRequestsChanged(refresh);
    return () => {
      live = false;
      off();
    };
  }, []);
  return list;
}

/** "IPCR Q3 2026 + 2", for the tile. */
export function toSignSummary(list: SignRequestView[] | null): string {
  if (list === null) return '…';
  if (list.length === 0) return 'Nothing to sign';
  return list.length === 1 ? list[0].title : `${list[0].title} + ${list.length - 1}`;
}

/**
 * To sign (send-for-signature-plan.md §4): the documents waiting on this
 * computer's accounts, grouped by the app they came from. Open signs you in
 * to the hub in the browser with Touch ID / Windows Hello and lands on the
 * document, where you review it and sign.
 */
export function ToSignView({ onBack }: { onBack: () => void }) {
  const list = useSignRequests();
  const [opening, setOpening] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const open = useCallback(async (request: SignRequestView) => {
    setOpening(request.id);
    setError(null);
    try {
      const result = await window.agent.openSignRequest(request.serverId, request.id);
      if (!result.ok && !result.declined && result.code !== 'in_progress') setError(result.error);
    } finally {
      setOpening(null);
    }
  }, []);

  const groups = new Map<string, SignRequestView[]>();
  for (const request of list ?? []) groups.set(request.app, [...(groups.get(request.app) ?? []), request]);

  return (
    <main className="page">
      <PageHeader
        title="To sign"
        sub={list && list.length > 0 ? `${list.length} ${list.length === 1 ? 'document needs' : 'documents need'} your signature.` : 'Documents waiting on your signature.'}
        onBack={onBack}
      />

      {error && (
        <Notice tone="error" role="alert">
          {error}
        </Notice>
      )}

      <section className="card page-fill" aria-busy={list === null} aria-label="Documents to sign">
        {list !== null && list.length === 0 && (
          <div className="empty">
            <div className="empty-icon">
              <Icon name="pen" />
            </div>
            <div className="title">Nothing to sign</div>
            <div className="sub">When someone sends you a document, it shows up here and you get a notification.</div>
          </div>
        )}
        {[...groups.entries()].map(([app, requests]) => (
          <div key={app} className="to-sign-group">
            <h2 className="card-label">{app}</h2>
            <ul className="reader-list">
              {requests.map((r) => (
                <li key={`${r.serverId}|${r.id}`}>
                  <span className="grow">
                    <span className="title">{r.title}</span>
                    <span className="sub">{[r.from, ago(r.requestedAt), r.canSign ? null : 'an earlier signatory signs first'].filter(Boolean).join(' · ')}</span>
                  </span>
                  <Button
                    variant={r.canSign ? 'primary' : 'secondary'}
                    iconEnd="forward"
                    disabled={opening !== null}
                    aria-label={`Open ${r.title}`}
                    onClick={() => void open(r)}
                  >
                    {opening === r.id ? 'Opening…' : 'Open'}
                  </Button>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </section>
    </main>
  );
}

/** "2h ago", "yesterday", "Mon", "Dec 2". */
export function ago(iso: string | null, now = Date.now()): string {
  if (!iso) return '';
  const then = Date.parse(iso);
  if (Number.isNaN(then)) return '';
  const minutes = Math.max(0, Math.round((now - then) / 60_000));
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  if (hours < 48) return 'yesterday';
  const date = new Date(then);
  return hours < 24 * 7
    ? date.toLocaleDateString(undefined, { weekday: 'short' })
    : date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}
