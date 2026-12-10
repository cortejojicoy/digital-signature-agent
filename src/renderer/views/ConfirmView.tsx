import { useEffect, useState } from 'react';

import type { CardReaderView, JobState, JobView } from '../../shared/ipc';
import { Icon } from '../icons';
import { currentPlatform, deviceTypeLabel, presenceLabel, protectionLabel } from '../labels';
import { AppHeader, Button, Hint, Notice, PasswordField, ResultView, displayOrigin } from '../ui';

const ARM_DELAY_MS = 1000;

// The window pops up over whatever the user is doing. Like browser permission
// prompts, ignore input until it has been visible and focused for a moment,
// so a click or keystroke meant for another app can't land on Approve.
function useArmedAfterFocus(): boolean {
  const [armed, setArmed] = useState(false);
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const arm = () => {
      setArmed(false);
      clearTimeout(timer);
      timer = setTimeout(() => setArmed(true), ARM_DELAY_MS);
    };
    const disarm = () => {
      clearTimeout(timer);
      setArmed(false);
    };
    if (document.hasFocus()) arm();
    window.addEventListener('focus', arm);
    window.addEventListener('blur', disarm);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('focus', arm);
      window.removeEventListener('blur', disarm);
    };
  }, []);
  return armed;
}

const PURPOSES: Record<string, string> = {
  sign_receipt: 'Sign a document',
  transfer: 'Move your signature',
  bind_card: 'Bind your ID card',
  web_session: 'Sign in with this computer',
};

// What the finished states say, per purpose.
const WORDS = {
  sign: { busy: 'Signing…', done: 'Signed', declined: 'Declined', nothing: 'Nothing was signed.', failed: 'Signing failed' },
  login: { busy: 'Signing in…', done: 'Signed in', declined: 'Denied', nothing: 'Nobody was signed in.', failed: 'Sign-in failed' },
  bind: { busy: 'Binding…', done: 'Card bound', declined: 'Cancelled', nothing: 'No card was bound.', failed: 'Binding failed' },
  // "Open in browser" (certificate pairings only: a platform key goes straight to Touch ID / Hello).
  open: { busy: 'Opening…', done: 'Opened in your browser', declined: 'Cancelled', nothing: 'Nothing was opened.', failed: 'Could not open' },
};

// Confirm window for each job (desktop-agent-plan.md §7.4). This is UX: the
// OS prompt that follows Approve is what the key itself enforces.
export function ConfirmView({ jobId }: { jobId: string }) {
  const [job, setJob] = useState<JobView | null | undefined>(undefined);
  const [state, setState] = useState<JobState | null>(null);
  const armed = useArmedAfterFocus();
  // Certificate pairings approve with the certificate password (certificate-password-pairing-plan.md §4).
  const [password, setPassword] = useState('');
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [retryAt, setRetryAt] = useState<number | null>(null);
  const waiting = useCountdown(retryAt);

  useEffect(() => {
    void window.agent.getJob(jobId).then(setJob);
    return window.agent.onJobState((s) => {
      if (s.id !== jobId) return;
      if (s.state === 'password_rejected') {
        // Ask again in this window; the job is still open on the server.
        setState(null);
        setPassword('');
        setPasswordError(s.error);
        setRetryAt(s.retryAt ? Date.parse(s.retryAt) : null);
        return;
      }
      setState(s);
    });
  }, [jobId]);

  if (job === undefined) return <main className="page" aria-busy="true" />;
  if (job === null) return <ResultView tone="neutral" title="Request expired" sub="Start again in the web app." />;

  const platform = currentPlatform();
  const opening = job.purpose === 'web_session';
  const words = job.login ? WORDS.login : opening ? WORDS.open : job.card?.bind ? WORDS.bind : WORDS.sign;
  const subject = `“${job.login ? job.serverName : job.documentTitle}”`;

  if (state) {
    switch (state.state) {
      case 'signing':
        return <ResultView tone="busy" title={words.busy} sub={subject} />;
      case 'waiting_for_os_prompt':
        return <ResultView tone="busy" title={`Approve with ${presenceLabel(platform, job.userPresence)}`} sub={subject} />;
      case 'waiting_for_card':
        return <CardPromptView state={state} subject={subject} onCancel={() => void window.agent.rejectJob(jobId)} />;
      case 'completed':
        return <ResultView title={words.done} sub="Return to your browser." />;
      case 'rejected':
        if (state.reason === 'card_timeout') {
          return <ResultView tone="neutral" title="No card was tapped" sub={`${words.nothing} Start again in your browser.`} />;
        }
        return <ResultView tone="neutral" title={words.declined} sub={words.nothing} />;
      case 'failed':
        return (
          <ResultView tone="error" title={words.failed}>
            <Notice tone="error">{state.error}</Notice>
          </ResultView>
        );
    }
  }

  const decline = () => void window.agent.rejectJob(jobId);
  const needsPassword = job.passwordRequired;
  const canApprove = armed && (!needsPassword || (password !== '' && waiting === 0));
  // A pointer click only (detail > 0): Enter / Space typed into a
  // window that just took focus must never approve.
  const approve = (e: { detail: number }) => {
    if (e.detail <= 0 || !canApprove) return;
    if (needsPassword) {
      setPasswordError(null);
      void window.agent.approveJob(jobId, { password });
      setPassword('');
    } else {
      void window.agent.approveJob(jobId);
    }
  };
  const key = needsPassword
    ? null
    : `${protectionLabel(job.protection)} · ${presenceLabel(platform, job.userPresence)}`;

  const passwordField = needsPassword && (
    <>
      <PasswordField
        label="Certificate password"
        value={password}
        onChange={setPassword}
        disabled={waiting > 0}
        enterSubmits={false}
        autoFocus
      />
      {passwordError && (
        <Notice tone="error" role="alert">
          {waiting > 0 ? `${passwordError.replace(/ Try again in .*$/, '')} Try again in ${waiting} s.` : passwordError}
        </Notice>
      )}
    </>
  );

  const header = (
    <AppHeader
      eyebrow={job.login ? 'Sign-in request' : opening ? 'Open in browser' : 'Signing request'}
      name={job.serverName}
      detail={<span className="mono">{displayOrigin(job.origin)}</span>}
    />
  );

  const actions = (
    <div className="actions-split">
      <Button size="block" icon="x" disabled={!armed} onClick={decline}>
        {job.login ? 'Deny' : 'Decline'}
      </Button>
      <Button
        size="block"
        variant="primary"
        icon={needsPassword ? (job.login ? 'check' : 'pen') : job.userPresence ? 'fingerprint' : 'check'}
        disabled={!canApprove}
        onClick={approve}
      >
        {needsPassword && !job.login && !opening ? 'Sign' : opening ? 'Open' : 'Approve'}
      </Button>
    </div>
  );

  if (job.login) {
    const code = job.login.matchCode;
    return (
      <main className="page">
        {header}
        <section className="card match-card">
          {job.login.note && <div className="title">{job.login.note}</div>}
          <div className="sub">Does your browser show this code?</div>
          {code.length <= 6 ? (
            <div className="match-code" aria-label={`Match code ${code.split('').join(' ')}`}>
              {code.split('').map((c, i) => (
                <span key={i} aria-hidden="true">
                  {c}
                </span>
              ))}
            </div>
          ) : (
            <div className="match-code-text">{code}</div>
          )}
        </section>

        <section className="card page-fill">
          <dl className="facts">
            {job.signerName && (
              <>
                <dt>Account</dt>
                <dd>
                  <strong>{job.signerName}</strong>
                </dd>
              </>
            )}
            <dt>Browser</dt>
            <dd>{job.login.browser || 'Unknown'}</dd>
            <dt>IP address</dt>
            <dd className="mono">{job.login.ip || 'Unknown'}</dd>
            <dt>Device</dt>
            <dd>{deviceTypeLabel(job.deviceType)}</dd>
            <dt>Key</dt>
            <dd>{key ?? 'Certificate password'}</dd>
          </dl>
        </section>

        {passwordField}
        <Hint>{job.login.note ? 'Only if the codes match and you just sent this document for signature.' : 'Only if the codes match and you just chose Sign in.'}</Hint>
        {actions}
      </main>
    );
  }

  return (
    <main className="page">
      {header}

      {job.transfer && (
        <Notice tone="info">
          Move <strong>{job.transfer.name}</strong>’s signature to {job.transfer.device}?
        </Notice>
      )}

      {/* The view's one scrolling region: in the rare worst case its rows scroll, never Approve / Decline. */}
      <section className="card page-fill">
        <div className="row row-top">
          <span className="tile tile-sm">
            <Icon name="document" size={20} />
          </span>
          <div className="grow">
            <div className="sub">
              {job.requestingApp
                ? `Requested by ${job.requestingApp}`
                : job.card?.bind
                  ? `Bind your ${job.card.label}`
                  : (PURPOSES[job.purpose] ?? job.purpose)}
            </div>
            <div className="document-title line-clamp-2" title={job.documentTitle}>
              {job.documentTitle}
            </div>
          </div>
        </div>
        <dl className="facts divider-top">
          <dt>Signer</dt>
          <dd>
            <strong>{job.signerName}</strong>
          </dd>
          {job.certificateName && (
            <>
              <dt>Certificate</dt>
              <dd>{job.certificateName}</dd>
            </>
          )}
          <dt>Device</dt>
          <dd>{deviceTypeLabel(job.deviceType)}</dd>
          {key && (
            <>
              <dt>Key</dt>
              <dd>{key}</dd>
            </>
          )}
          {job.card && (
            <>
              <dt>{job.card.label}</dt>
              <dd>{job.card.bind ? 'Tap the card after Approve' : job.card.hint ? `Card ${job.card.hint} · tap after Approve` : 'Tap after Approve'}</dd>
            </>
          )}
        </dl>
      </section>

      {passwordField}
      <Hint>Only if you just started this in your browser.</Hint>
      {actions}
    </main>
  );
}

/**
 * After Approve, when the job needs the holder's ID card (rfid-uplb-binding-plan.html).
 * The main process re-sends this state as readers come and go, and with
 * `error` after a tap that didn't count. Cancel stops the wait.
 */
function CardPromptView({
  state,
  subject,
  onCancel,
}: {
  state: {
    label: string;
    hint?: string;
    bind: boolean;
    error?: string;
    readers: CardReaderView[];
    permission?: { appName: string; firstTime: boolean };
  };
  subject: string;
  onCancel: () => void;
}) {
  const readers = state.readers;
  const title = state.bind ? `Tap the ${state.label} to bind` : `Tap your ${state.label}`;
  const sub = state.bind ? 'Hold it on the reader for a moment.' : state.hint ? `Card ${state.hint} · for ${subject}` : `For ${subject}`;
  return (
    <main className="page page-center" aria-live="polite">
      <div className="tap-icon" aria-hidden="true">
        <Icon name="idCard" size={30} stroke={1.75} />
      </div>
      <div>
        <h1 className="result-title">{title}</h1>
        <p className="result-sub">{sub}</p>
      </div>
      {state.permission ? (
        <AllowCardReader permission={state.permission} />
      ) : (
        state.error && (
          <Notice tone="error" role="alert">
            {state.error}
          </Notice>
        )
      )}
      <p
        className={`reader-status line-clamp-2 ${readers.length ? '' : 'reader-missing'}`}
        title={readers.length ? readers.map((r) => r.name).join(', ') : undefined}
      >
        {readers.length ? `Reader: ${readers.map((r) => r.name).join(', ')}` : 'No card reader found. Plug one in.'}
      </p>
      <Button icon="x" onClick={onCancel}>
        Cancel
      </Button>
    </main>
  );
}

/**
 * A keyboard-type reader is plugged in but macOS won't let the agent read it
 * yet. Allowed while the agent runs, the wait restarts by itself; if macOS only
 * applies it at start, Restart agent does that (the request starts again in the browser).
 */
function AllowCardReader({ permission }: { permission: { appName: string; firstTime: boolean } }) {
  const [asked, setAsked] = useState(false);
  return (
    <Notice
      tone="warning"
      role="alert"
      actions={
        asked ? (
          <>
            <Button size="sm" variant="primary" icon="refresh" onClick={() => void window.agent.restartAgent()}>
              Restart agent
            </Button>
            <Button size="sm" icon="external" onClick={() => void window.agent.allowInputMonitoring()}>
              Open Settings again
            </Button>
          </>
        ) : (
          <Button
            size="sm"
            variant="primary"
            icon="external"
            onClick={() => {
              setAsked(true);
              void window.agent.allowInputMonitoring();
            }}
          >
            {permission.firstTime ? 'Allow' : 'Open Settings'}
          </Button>
        )
      }
    >
      <strong>Allow the card reader.</strong>{' '}
      {asked ? (
        <>
          Turn on <strong>{permission.appName}</strong> under Input Monitoring, then tap your card. Still not read? Restart the agent and
          sign again from your browser.
        </>
      ) : (
        <>
          In Input Monitoring, turn on <strong>{permission.appName}</strong>. Then tap your card.
        </>
      )}
    </Notice>
  );
}

/** Seconds until `until` (a timestamp), ticking down; 0 once it has passed. */
function useCountdown(until: number | null): number {
  const left = () => (until ? Math.max(0, Math.ceil((until - Date.now()) / 1000)) : 0);
  const [seconds, setSeconds] = useState(left);
  useEffect(() => {
    setSeconds(left());
    if (!until) return;
    const timer = setInterval(() => {
      const next = left();
      setSeconds(next);
      if (next === 0) clearInterval(timer);
    }, 1000);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [until]);
  return seconds;
}
