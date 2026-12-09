import { useCallback, useEffect, useState, type ReactNode } from 'react';

import type { CertificateView, KeySourceView, ServerView, StatusView as Status, UpdateView } from '../../shared/ipc';
import { Icon } from '../icons';
import { deviceTypeLabel, formatDate, keyStorageLabel, presenceLabel } from '../labels';
import { Button, Hint, IconButton, Notice, displayOrigin, monogram } from '../ui';
import { ConfirmUnpair, OfflinePrompt, useUnpair } from '../unpair';
import { AboutDialog } from './AboutDialog';
import { cardReaderSummary, useCardReaders } from './CardReaderSettingsView';
import { KeyStorageView } from './KeyStorageView';
import { toSignSummary, useSignRequests } from './ToSignView';

interface Props {
  onPair: () => void;
  /** Change next to the key storage (pkcs12-key-storage-plan.md §7.3). */
  onChangeStorage: () => void;
  onImport: () => void;
  onVerify: () => void;
  onCardReader: () => void;
  /** The "To sign" tile (send-for-signature-plan.md §4). */
  onToSign: () => void;
}

export function StatusView({ onPair, onChangeStorage, onImport, onVerify, onCardReader, onToSign }: Props) {
  const [status, setStatus] = useState<Status | null>(null);

  const refresh = useCallback(() => {
    void window.agent.getStatus().then(setStatus);
  }, []);

  useEffect(() => {
    refresh();
    return window.agent.onStatusChanged(refresh);
  }, [refresh]);

  if (!status) return <main className="page" aria-busy="true" />;
  // First launch: choose where the signing key lives before anything else (§1.1).
  if (status.keyStorage.selected === null) {
    return <KeyStorageView status={status} onImport={onImport} onDone={refresh} />;
  }

  return (
    <main className="page">
      <Header status={status} onChanged={refresh} />
      <ComputerCard status={status} onChange={onChangeStorage} onImport={onImport} onChanged={refresh} />
      <AppsCard status={status} onPair={onPair} onChanged={refresh} />
      <Tools onVerify={onVerify} onCardReader={onCardReader} onToSign={onToSign} />
    </main>
  );
}

// ── This computer ──

function ComputerCard({
  status,
  onChange,
  onImport,
  onChanged,
}: {
  status: Status;
  onChange: () => void;
  onImport: () => void;
  onChanged: () => void;
}) {
  const [note, setNote] = useState<string | null>(null);
  const caps = status.capabilities;
  const certificateMode = status.keyStorage.selected === 'pkcs12';
  const certificate = status.keyStorage.certificate;

  const remove = async (c: CertificateView) => {
    setNote(null);
    const result = await window.agent.removeCertificate(c.id);
    if (!result.ok) setNote(result.error);
    onChanged();
  };

  let tile: 'accent' | 'neutral' | 'warn' = 'accent';
  let title: ReactNode;
  let sub: string;
  if (certificateMode && certificate) {
    title = (
      <span className="title-row">
        <span className="title">{certificate.commonName}</span>
        {certificate.pnpki && <span className="badge">PNPKI</span>}
      </span>
    );
    sub = 'Password approves each use';
  } else if (certificateMode) {
    tile = 'neutral';
    title = <span className="title">Certificate file</span>;
    sub = 'No certificate imported yet';
  } else if (caps.hardware) {
    title = <span className="title">{keyStorageLabel(status.platform, 'platform')}</span>;
    sub = caps.userPresence ? `Approve with ${presenceLabel(status.platform, true)}` : 'No OS prompt on use';
  } else {
    tile = 'warn';
    title = (
      <span className="title-row">
        <span className="title">Software key</span>
        <span className="badge badge-warn">Lower assurance</span>
      </span>
    );
    sub = 'No security chip found';
  }

  return (
    <section className="card" aria-labelledby="computer-title">
      <h2 id="computer-title" className="card-label">
        This computer
      </h2>
      <div className="row">
        <div className={`tile ${tile === 'neutral' ? 'tile-neutral' : tile === 'warn' ? 'tile-warn' : ''}`}>
          <Icon name={certificateMode ? 'certificate' : 'chip'} size={22} />
        </div>
        <div className="grow">
          {title}
          <div className="sub">{sub}</div>
        </div>
        <Button icon="switch" onClick={onChange}>
          Change
        </Button>
      </div>

      {!certificateMode && caps.hardware && (
        <div className="chips">
          <Chip>Hardware key</Chip>
          {caps.attestation && <Chip>Attested</Chip>}
          <Chip>Can't be copied</Chip>
        </div>
      )}

      {certificateMode && !certificate && (
        <Notice
          tone="warning"
          actions={
            <Button size="sm" variant="primary" icon="download" onClick={onImport}>
              Import certificate
            </Button>
          }
        >
          Import your .p12 or .pfx to pair apps.
        </Notice>
      )}

      {certificate?.expiresSoon && certificateMode && (
        <Notice tone="warning" role="status">
          <strong>Expires {formatDate(certificate.notAfter)}.</strong> Import the renewed file.
        </Notice>
      )}

      {certificateMode && certificate && (
        <details>
          <summary>Certificate details</summary>
          <dl className="facts facts-small selectable">
            <dt>Issuer</dt>
            <dd>{certificate.issuerName}</dd>
            <dt>Valid</dt>
            <dd>
              {formatDate(certificate.notBefore)} – {formatDate(certificate.notAfter)}
            </dd>
            <dt>Serial</dt>
            <dd className="mono">{certificate.serialHex}</dd>
            <dt>SHA-256</dt>
            <dd className="mono">{certificate.fingerprint256}</dd>
            <dt>Key</dt>
            <dd>{certificateHolder(status.platform)}</dd>
          </dl>
          <div className="notice-actions details-actions">
            <Button size="sm" icon="download" onClick={onImport}>
              Import another
            </Button>
            <Button
              size="sm"
              icon="trash"
              disabled={certificate.usedBy.length > 0}
              title={certificate.usedBy.length > 0 ? 'Unpair its apps to remove it' : undefined}
              onClick={() => void remove(certificate)}
            >
              Remove
            </Button>
          </div>
        </details>
      )}

      {note && (
        <Notice tone="error" role="alert">
          {note}
        </Notice>
      )}
    </section>
  );
}

function Chip({ children }: { children: ReactNode }) {
  return (
    <span className="chip">
      <Icon name="check" size={14} stroke={2} />
      {children}
    </span>
  );
}

function certificateHolder(platform: Status['platform']): string {
  if (platform === 'macos') return 'Encrypted, sealed to this Mac';
  if (platform === 'windows') return 'Encrypted, protected by Windows';
  return 'Encrypted with its password';
}

// ── Paired apps: the only part that scrolls ──

function AppsCard({ status, onPair, onChanged }: { status: Status; onPair: () => void; onChanged: () => void }) {
  const [retrying, setRetrying] = useState<string | null>(null);
  // "Keep" on the notice about the other storage's pairings (certificate-password-pairing-plan.md §5.3).
  const [keepMixed, setKeepMixed] = useState(false);
  const unpairing = useUnpair(onChanged);
  const web = useWebSessions(onChanged);
  // The app whose Unpair was clicked: it asks before anything happens (agent-window-and-unpair-sync-plan.md B5).
  const [confirming, setConfirming] = useState<string | null>(null);

  const storage = status.keyStorage;
  const selected: KeySourceView = storage.selected ?? 'platform';
  const servers = status.servers;
  // One key storage at a time (§5): pairings of the other one only survive from an older version.
  const mixed = servers.filter((s) => s.keySource !== selected);
  const canPair = selected === 'platform' || storage.certificate !== null;
  const olderInUse = selected === 'pkcs12' ? storage.olderCertificates.filter((c) => c.usedBy.length > 0) : [];
  const empty = servers.length === 0 && status.pendingRevokes.length === 0;

  const retry = async (origin: string) => {
    setRetrying(origin);
    try {
      await window.agent.retryRevokes(origin);
    } finally {
      setRetrying(null);
      onChanged();
    }
  };

  return (
    <section className="card apps-card page-fill" aria-labelledby="apps-title">
      <div className="card-head">
        <h2 id="apps-title" className="card-label">
          Paired apps
        </h2>
        {servers.length > 0 && <span className="badge badge-count">{servers.length}</span>}
        <span className="grow" />
        <Button
          variant="primary"
          icon="plus"
          disabled={!canPair}
          title={canPair ? undefined : 'Import your certificate first'}
          onClick={onPair}
        >
          Pair app
        </Button>
      </div>
      {!empty && <Hint>One account per app · one computer per account</Hint>}

      <div className="apps-scroll">
        {unpairing.note && (
          <Notice tone="info" role="status">
            {unpairing.note}
          </Notice>
        )}
        {web.note && (
          <Notice tone={web.note.error ? 'warning' : 'info'} role="status">
            {web.note.text}
          </Notice>
        )}
        {mixed.length > 0 && !keepMixed && (
          <Notice
            tone="warning"
            role="alert"
            actions={
              <>
                <Button
                  size="sm"
                  variant="primary"
                  icon="unlink"
                  onClick={() => void window.agent.switchKeyStorage(selected).then(onChanged)}
                >
                  Unpair {mixed.length === 1 ? 'it' : 'them'}
                </Button>
                <Button size="sm" onClick={() => setKeepMixed(true)}>
                  Keep for now
                </Button>
              </>
            }
          >
            {mixed.map((s) => s.name).join(', ')} {mixed.length === 1 ? 'uses' : 'use'} the other key storage. Unpair, then pair
            again.
          </Notice>
        )}
        {olderInUse.map((c) => (
          <Notice key={c.id} tone="warning">
            {c.usedBy.join(', ')} still {c.usedBy.length === 1 ? 'signs' : 'sign'} with {c.commonName} (until{' '}
            {formatDate(c.notAfter)}). Pair again to use the new certificate.
          </Notice>
        ))}

        {empty ? (
          <div className="empty">
            <div className="empty-icon">
              <Icon name="link" />
            </div>
            <div className="title">No apps yet</div>
            <div className="sub">
              On the app's website, choose <strong>Pair this computer</strong>.
            </div>
          </div>
        ) : (
          <ul className="app-list">
            {servers.map((s) => (
              <AppItem
                key={s.id}
                server={s}
                otherStorage={s.keySource !== selected}
                busy={unpairing.busy === s.id}
                offline={unpairing.offline?.serverId === s.id}
                confirming={confirming === s.id}
                onUnpair={() => setConfirming(s.id)}
                opening={web.busy === `open:${s.id}`}
                signingOut={web.busy?.startsWith(`end:${s.id}`) === true}
                onOpen={() => void web.open(s)}
                onSignOut={(sid) => void web.signOut(s, sid)}
                prompt={
                  unpairing.offline?.serverId === s.id ? (
                    <OfflinePrompt
                      serverName={unpairing.offline.serverName}
                      busy={unpairing.busy === s.id}
                      onRemove={() => void unpairing.removeAnyway()}
                      onKeep={unpairing.keep}
                    />
                  ) : (
                    confirming === s.id && (
                      <ConfirmUnpair
                        serverName={s.name}
                        userName={s.userName}
                        browsers={s.webSessions ? s.sessions.length : 0}
                        busy={unpairing.busy === s.id}
                        onKeep={() => setConfirming(null)}
                        onUnpair={() => void unpairing.unpair(s.id, s.name).finally(() => setConfirming(null))}
                      />
                    )
                  )
                }
              />
            ))}
            {status.pendingRevokes.map((r) => (
              <li key={`${r.origin}|${r.queuedAt}`} className="app-item">
                <div className="tile tile-sm tile-warn">
                  <Icon name="clock" />
                </div>
                <div className="grow">
                  <div className="title-row">
                    <span className="title">{r.serverName}</span>
                    <span className="badge badge-warn">Unpairing</span>
                  </div>
                  <div className="mono sub">{displayOrigin(r.origin)}</div>
                  <div className="sub" title={`Removed here ${formatWhen(r.queuedAt)}. Until it hears, your account can't pair another computer.`}>
                    Server not notified yet · retrying hourly
                  </div>
                </div>
                <Button
                  size="sm"
                  icon="refresh"
                  spinning={retrying === r.origin}
                  disabled={retrying === r.origin}
                  onClick={() => void retry(r.origin)}
                >
                  Retry
                </Button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}

/**
 * "Open" and "Sign out everywhere" for hubs with browser sessions
 * (package docs/hub/sessions.md). `busy`: "open:<server>" or "end:<server>[:<sid>]".
 */
function useWebSessions(onChanged: () => void) {
  const [busy, setBusy] = useState<string | null>(null);
  const [note, setNote] = useState<{ text: string; error: boolean } | null>(null);

  const open = async (s: ServerView) => {
    setBusy(`open:${s.id}`);
    setNote(null);
    try {
      const result = await window.agent.openWebSession(s.id);
      if (!result.ok && !result.declined && result.code !== 'in_progress') setNote({ text: result.error, error: true });
    } finally {
      setBusy(null);
    }
  };

  const signOut = async (s: ServerView, sid?: string) => {
    setBusy(sid ? `end:${s.id}:${sid}` : `end:${s.id}`);
    setNote(null);
    try {
      const result = await window.agent.endSessions(s.id, sid);
      if (!result.ok) setNote({ text: result.error, error: true });
      else if (!sid) setNote({ text: `Signed out of ${s.name} in ${browsersWord(result.ended)}.`, error: false });
    } finally {
      setBusy(null);
      onChanged();
    }
  };

  return { busy, note, open, signOut };
}

function browsersWord(n: number): string {
  return n === 1 ? '1 browser' : `${n} browsers`;
}

/** "Chrome, Safari": the browser names (before " on <OS>"), each once. */
export function browserNames(sessions: { browser?: string | null }[]): string {
  const names = new Set<string>();
  for (const session of sessions) {
    const name = (session.browser ?? '').split(' on ')[0].trim();
    if (name) names.add(name);
  }
  return [...names].join(', ');
}

function AppItem({
  server: s,
  otherStorage,
  busy,
  offline,
  confirming,
  onUnpair,
  opening,
  signingOut,
  onOpen,
  onSignOut,
  prompt,
}: {
  server: ServerView;
  otherStorage: boolean;
  busy: boolean;
  offline: boolean;
  confirming: boolean;
  onUnpair: () => void;
  opening: boolean;
  signingOut: boolean;
  onOpen: () => void;
  /** No sid: every browser. */
  onSignOut: (sid?: string) => void;
  prompt: ReactNode;
}) {
  const others = s.otherDevices.length;
  const browsers = s.webSessions ? s.sessions.length : 0;
  return (
    <li className="app-item">
      <div className="monogram">{monogram(s.name)}</div>
      <div className="grow">
        <div className="title-row">
          <span className="title">{s.name}</span>
          {s.insecure && <span className="badge badge-warn">HTTP</span>}
          {otherStorage && <span className="badge badge-warn">Other key</span>}
        </div>
        <div className="mono sub">{displayOrigin(s.origin)}</div>
        <div className="sub">{[s.userName, s.deviceLabel || deviceTypeLabel(s.deviceType)].filter(Boolean).join(' · ')}</div>
        {others > 0 && (
          <details>
            <summary>
              Also on {others} other {others === 1 ? 'device' : 'devices'}
            </summary>
            <ul>
              {s.otherDevices.map((d, i) => (
                <li key={i}>
                  {d.label}
                  {d.deviceType ? ` · ${deviceTypeLabel(d.deviceType)}` : ''}
                </li>
              ))}
            </ul>
          </details>
        )}
        {browsers > 0 && (
          <details className="sessions">
            <summary>
              Signed in on {browsersWord(browsers)}
              {browserNames(s.sessions) ? ` · ${browserNames(s.sessions)}` : ''}
            </summary>
            <ul>
              {s.sessions.map((b) => (
                <li key={b.sid}>
                  <span className="grow">
                    {b.browser || 'A browser'}
                    {b.ip ? ` · ${b.ip}` : ''}
                    {b.lastSeenAt ? ` · ${formatWhen(b.lastSeenAt)}` : ''}
                  </span>
                  <button type="button" className="link-btn" disabled={signingOut} onClick={() => onSignOut(b.sid)}>
                    Sign out
                  </button>
                </li>
              ))}
            </ul>
            <div className="details-actions">
              <Button size="sm" icon="x" disabled={signingOut} spinning={signingOut} onClick={() => onSignOut()}>
                {signingOut ? 'Signing out…' : 'Sign out everywhere'}
              </Button>
            </div>
          </details>
        )}
        {prompt}
      </div>
      <div className="app-actions">
        {s.webSessions && (
          <Button
            size="sm"
            variant="soft"
            icon="external"
            disabled={opening || busy || confirming}
            title={`Sign in to ${s.name} in your browser`}
            onClick={onOpen}
          >
            {opening ? 'Opening…' : 'Open'}
          </Button>
        )}
        <Button size="sm" icon="unlink" disabled={busy || offline || confirming} onClick={onUnpair}>
          {busy ? 'Unpairing…' : 'Unpair'}
        </Button>
      </div>
    </li>
  );
}

// ── Tools: verify a PDF, the ID card reader ──

// One row of two, so the paired apps keep the room
// (agent-window-and-unpair-sync-plan.md A3). The card reader opens its own screen.
function Tools({ onVerify, onCardReader, onToSign }: { onVerify: () => void; onCardReader: () => void; onToSign: () => void }) {
  const readers = useCardReaders();
  const summary = readers ? cardReaderSummary(readers) : '…';
  const toSign = useSignRequests();
  const waiting = toSign?.length ?? 0;
  return (
    <nav className="tools" aria-label="Tools">
      <button type="button" className={waiting > 0 ? 'tool-btn tool-btn-on' : 'tool-btn'} onClick={onToSign} title={toSignSummary(toSign)}>
        <span className={waiting > 0 ? 'tile tile-xs' : 'tile tile-xs tile-neutral'}>
          <Icon name="pen" />
        </span>
        <span className="grow">
          <span className="toggle-title">
            To sign
            {waiting > 0 && <span className="badge badge-gold">{waiting}</span>}
          </span>
          <span className="sub">{toSignSummary(toSign)}</span>
        </span>
      </button>
      <button type="button" className="tool-btn" onClick={onVerify}>
        <span className="tile tile-xs tile-neutral">
          <Icon name="document" />
        </span>
        <span className="grow">
          <span className="toggle-title">Verify a PDF</span>
          <span className="sub">Check a signed file</span>
        </span>
      </button>
      <button type="button" className="tool-btn" onClick={onCardReader} title={summary}>
        <span className="tile tile-xs tile-neutral">
          <Icon name="idCard" />
        </span>
        <span className="grow">
          <span className="toggle-title">Card reader</span>
          <span className="sub">{summary}</span>
        </span>
      </button>
    </nav>
  );
}

// ── Header: name, version and the update control ──

function Header({ status, onChanged }: { status: Status; onChanged: () => void }) {
  const [update, setUpdate] = useState<UpdateView>({ state: 'idle' });
  const [showAbout, setShowAbout] = useState(false);
  const closeAbout = useCallback(() => setShowAbout(false), []);

  useEffect(() => {
    void window.agent.getUpdate().then(setUpdate);
    return window.agent.onUpdateChanged(setUpdate);
  }, []);

  const check = () => void window.agent.checkForUpdates();
  const install = () => void window.agent.installUpdate();

  let note: ReactNode = null;
  let control: ReactNode;
  switch (update.state) {
    case 'available':
      note = <span className="accent">{update.release.version} available</span>;
      control =
        update.install === 'download' ? (
          <Button variant="soft" icon="download" onClick={install}>
            Update
          </Button>
        ) : (
          <Button variant="soft" icon="external" onClick={install}>
            Download
          </Button>
        );
      break;
    case 'downloading':
      note = <span>Downloading {update.percent}%</span>;
      control = <IconButton icon="refresh" label="Downloading…" spinning disabled />;
      break;
    case 'ready':
      note = <span className="accent">{update.release.version} ready</span>;
      control = (
        <Button variant="soft" icon="refresh" onClick={install}>
          Restart
        </Button>
      );
      break;
    case 'checking':
      note = <span>Checking…</span>;
      control = <IconButton icon="refresh" label="Checking…" spinning disabled />;
      break;
    case 'up_to_date':
      note = (
        <span className="ok">
          <Icon name="checkCircle" size={14} stroke={2} />
          Up to date
        </span>
      );
      control = <IconButton icon="refresh" label={`Checked ${formatTime(update.checkedAt)} · check again`} onClick={check} />;
      break;
    case 'error':
      note = (
        <span className="error" title={update.message}>
          Update check failed
        </span>
      );
      control = <IconButton icon="refresh" label="Try again" onClick={check} />;
      break;
    default:
      control = <IconButton icon="refresh" label="Check for updates" onClick={check} />;
  }

  return (
    <header className="row">
      <div className="app-tile">
        <Icon name="shield" size={22} />
      </div>
      <div className="grow">
        <h1 className="app-title">UPLB Signature</h1>
        <div className="version-line" aria-live="polite">
          <button type="button" className="link-btn" title="About this app" onClick={() => setShowAbout(true)}>
            v{status.version}
          </button>
          {note && <span aria-hidden="true">·</span>}
          {note}
        </div>
      </div>
      {control}
      {showAbout && (
        <AboutDialog
          version={status.version}
          platform={status.platform}
          capabilities={status.capabilities}
          update={update}
          developerMode={status.developerMode}
          onDeveloperMode={(on) => void window.agent.setDeveloperMode(on).then(onChanged)}
          onClose={closeAbout}
        />
      )}
    </header>
  );
}

function formatTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' });
}

function formatWhen(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? ''
    : d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
}
