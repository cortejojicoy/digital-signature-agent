// App lifecycle, single-instance lock, protocol links, tray and windows
// (desktop-agent-plan.md §7).
import { execFile } from 'node:child_process';
import { X509Certificate, randomBytes } from 'node:crypto';
import { promises as fs } from 'node:fs';
import path from 'node:path';

import {
  app,
  BrowserWindow,
  dialog,
  ipcMain,
  Menu,
  nativeImage,
  nativeTheme,
  net,
  Notification,
  safeStorage,
  session,
  shell,
  Tray,
  type IpcMainInvokeEvent,
} from 'electron';

import {
  IPC,
  type CertificateErrorView,
  type CertificateFileResult,
  type CertificateImportResult,
  type CertificatePreviewResult,
  type CertificateRemoveResult,
  type CertificateView,
  type CardReadersView,
  type CardReaderView,
  type EndSessionsResult,
  type IdentifyReaderResult,
  type InputMonitoringView,
  type JobState,
  type JobView,
  type KeyStorageView,
  type OpenWebSessionResult,
  type PairingPreviewResult,
  type PairingProgressView,
  type SwitchResultView,
  type PairingResult,
  type StatusView,
  type UpdateView,
  type VerifyPrefs,
  type VerifyResult,
} from '../shared/ipc';
import { Agent, type CertificateSummary } from './agent';
import { CertificateError, CertificateStore } from './certificates';
import { APP_ORIGIN, appUrl, handleAppScheme, registerAppScheme } from './app-protocol';
import type { Approval, CardPrompt, ConfirmRequest, JobOutcome, RetryReason } from './jobs';
import { loadNativeKeyStore, type Capabilities, type KeySource, type Sealer } from './keystore';
import { PairingError, type PairingProgress } from './pairing';
import { SCHEME, linkFromArgv, pdfFromArgv } from './protocol';
import { AVOID_KEYCHAIN } from './build-info';
import { cardLabel, createRfid, isRfidError, NO_RFID, type Rfid, type RfidAddon } from './rfid';
import { MAX_WEDGE_DEVICES, SettingsStore } from './settings';
import { Store, sealedTokenCipher, type TokenCipher } from './store';
import { ALL_RELEASES_PAGE } from './release';
import { checkForUpdates, getUpdateStatus, installUpdate, startUpdater } from './updater';
import { PdfFileError, PdfVerifier, readPdfFile } from './verify/verifier';
import { DownloadsWatcher } from './downloads-watch';
import { installQuickAction, quickActionInstalled } from './quick-action';

const APP_ROOT = path.join(__dirname, '..', '..');
const RENDERER_DIR = path.join(APP_ROOT, 'dist', 'renderer');
const PRELOAD = path.join(APP_ROOT, 'dist', 'preload', 'index.js');
const DEV = !app.isPackaged;

// Every window has one fixed size; only the paired apps list scrolls.
const WINDOW_WIDTH = 460;
const WINDOW_HEIGHT = 608;
// The page's background, so a window never flashes white before it paints.
const WINDOW_BACKGROUND = '#111113';

// A chosen .p12 waits in memory for its password this long (pkcs12-key-storage-plan.md §6.3).
const CERTIFICATE_FILE_TTL_MS = 5 * 60_000;
const MAX_CERTIFICATE_FILE = 64 * 1024;
// Checked PDFs the page may ask to open in the PDF viewer, by token.
const MAX_VERIFIED_FILES = 20;
/** electron-builder.yml appId: what the Finder Quick Action opens files with. */
const APP_BUNDLE_ID = 'com.kukux.signagent';

// System Settings → Privacy & Security → Input Monitoring, which keyboard-type
// card readers need on macOS. No app can turn it on for itself.
const INPUT_MONITORING_SETTINGS = 'x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent';

/** What System Settings lists for this process: under npm run dev, macOS asks for Electron or its terminal. */
function permissionAppName(): string {
  return app.isPackaged ? app.getName() : 'Electron (or the terminal running npm run dev)';
}

/**
 * Clears this app's own Input Monitoring entry, so macOS asks again for this
 * exact copy. A build signed ad hoc (the free build) is known to macOS by its
 * hash: after an update or reinstall the switch that's on in System Settings
 * belongs to the old copy, and this one stays denied. Its own bundle id only;
 * needs no admin rights. False when it couldn't (npm run dev, not macOS).
 */
async function resetInputMonitoring(): Promise<boolean> {
  if (process.platform !== 'darwin' || !app.isPackaged) return false;
  let bundleId = 'com.kukux.signagent';
  try {
    const plist = await fs.readFile(path.join(path.dirname(process.execPath), '..', 'Info.plist'), 'utf8');
    bundleId = /<key>CFBundleIdentifier<\/key>\s*<string>([^<]+)<\/string>/.exec(plist)?.[1] ?? bundleId;
  } catch {
    // Keep electron-builder.yml's appId.
  }
  return new Promise((resolve) => {
    execFile('/usr/bin/tccutil', ['reset', 'ListenEvent', bundleId], { timeout: 10_000 }, (err) => resolve(!err));
  });
}

function inputMonitoringHelp(): string {
  return `Allow ${permissionAppName()} under Input Monitoring so it can read keyboard-type card readers.`;
}

// ── Single instance + protocol registration (§7.2) ──

if (!app.requestSingleInstanceLock()) {
  app.quit();
} else {
  if (process.defaultApp && process.argv.length >= 2) {
    app.setAsDefaultProtocolClient(SCHEME, process.execPath, [path.resolve(process.argv[1])]);
  } else {
    app.setAsDefaultProtocolClient(SCHEME);
  }
  app.enableSandbox();
  // Free macOS builds: keep Chromium out of the login keychain (build-info.ts).
  if (AVOID_KEYCHAIN) app.commandLine.appendSwitch('use-mock-keychain');
  registerAppScheme();
  main();
}

function main(): void {
  const pendingLinks: string[] = [];
  let agent: Agent | null = null;
  let tray: Tray | null = null;
  let rebuildTray: (() => void) | null = null;
  // Shown notifications, kept until clicked or closed so their click still arrives.
  const liveNotifications = new Set<Notification>();
  let mainWindow: BrowserWindow | null = null;
  let pairingAbort: AbortController | null = null;
  // Resolves the "already paired here: re-pair?" question of the running pairing.
  let repairAnswer: ((repair: boolean) => void) | null = null;
  // The devices page from the last account_already_paired failure. The
  // renderer can only ask to open this one, never a URL of its own.
  let devicesPage: string | null = null;
  let settings: SettingsStore | null = null;
  // Developer mode: plain http:// to local-network apps. Always on under npm run dev.
  let developerMode = DEV;
  // The .p12 the user picked, held here so the page never sees its path or bytes.
  let certificateFile: { token: string; name: string; data: Buffer; expires: number } | null = null;
  // Verify a PDF: files opened with the agent before `ready`, and the paths
  // behind the tokens the page holds (it never sees a path itself).
  let verifier: PdfVerifier | null = null;
  const pendingFiles: string[] = [];
  const verifiedFiles = new Map<string, string>();
  let verifyRequests = 0;
  // Signed PDFs that land in Downloads (send-for-signature-plan.html, "Verify"),
  // and the tokens the page holds for them.
  let downloadsWatcher: DownloadsWatcher | null = null;
  const recentTokens = new Map<string, string>();

  interface PendingConfirm {
    request: ConfirmRequest;
    window: BrowserWindow;
    resolve: (answer: Approval) => void;
    decided: boolean;
    /** What the window shows once Approve (and the card, if any) is done. */
    afterApprove?: JobState;
    /** Waiting for the ID card (rfid-uplb-binding-plan.html): Decline or close aborts. */
    card?: {
      prompt: CardPrompt;
      readers: CardReaderView[];
      timer?: ReturnType<typeof setInterval>;
      /** Keyboard-type readers plugged in and macOS's answer, as last seen: a change restarts the wait. */
      watched?: string;
      /** The macOS permission prompt was shown for this wait. */
      asked?: boolean;
      /** Set while a keyboard-type reader is plugged in and macOS doesn't allow reading it yet. */
      permission?: { appName: string; firstTime: boolean };
    };
    cardAbort?: AbortController;
    /** Aborted when the readers change mid-wait, so the wait starts again with them. */
    cardRestart?: AbortController;
    /** The card was read; a certificate password retry doesn't ask for it again. */
    cardRead?: boolean;
  }
  const confirms = new Map<string, PendingConfirm>();
  let activeConfirm: PendingConfirm | null = null;
  // ID card readers: the addon's, or none in an older build.
  let rfid: Rfid = NO_RFID;
  // A running keyboard-reader set-up, so the page can cancel it.
  let identifyAbort: AbortController | null = null;
  // Input Monitoring was reset this run (resetInputMonitoring): don't clear a switch the user just turned on.
  let inputMonitoringReset = false;

  const deliver = (raw: string) => {
    if (agent) void agent.handleLink(raw);
    else pendingLinks.push(raw);
  };

  // macOS delivers links via open-url, possibly before `ready`.
  app.on('open-url', (event, url) => {
    event.preventDefault();
    deliver(url);
  });
  // macOS delivers "Open With" files via open-file, possibly before `ready`.
  app.on('open-file', (event, filePath) => {
    event.preventDefault();
    openFileFromOs(filePath);
  });
  // Windows delivers links, and files opened with the agent, in the argv of a second launch.
  app.on('second-instance', (_event, argv, workingDirectory) => {
    const link = linkFromArgv(argv);
    const pdf = link ? null : pdfFromArgv(argv);
    if (link) deliver(link);
    else if (pdf) openFileFromOs(path.resolve(workingDirectory, pdf));
    else showMainWindow();
  });

  app.on('window-all-closed', () => {
    // Tray app: keep running with no windows.
  });

  // ── Hardening (§7.1) ──

  app.on('web-contents-created', (_event, contents) => {
    contents.on('will-navigate', (e) => e.preventDefault());
    contents.on('will-redirect', (e) => e.preventDefault());
    contents.on('will-attach-webview', (e) => e.preventDefault());
    contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  });

  app.whenReady().then(async () => {
    // Dark by default, whatever the system appearance.
    nativeTheme.themeSource = 'dark';
    handleAppScheme(RENDERER_DIR);
    session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => callback(false));
    session.defaultSession.setPermissionCheckHandler(() => false);
    session.defaultSession.setDevicePermissionHandler(() => false);
    if (process.platform === 'darwin') app.dock?.hide();

    const keystore = loadNativeKeyStore(APP_ROOT, { keyDirectory: path.join(app.getPath('userData'), 'keys') });
    if (typeof keystore.rfidWaitForTap === 'function') rfid = createRfid(keystore as RfidAddon);
    const store = new Store(app.getPath('userData'), tokenCipher(keystore));
    await store.load();
    settings = new SettingsStore(app.getPath('userData'));
    const saved = await settings.load();
    developerMode = DEV || saved.developerMode;
    // People who paired before the chooser existed keep their security-chip keys, unasked.
    if (saved.keyStorage === null && store.list().length > 0) await settings.update({ keyStorage: 'platform' });
    const certificates = new CertificateStore(app.getPath('userData'));
    await certificates.load();

    // In Developer mode, requests go through Chromium's network stack, which
    // trusts the OS certificate store, so Herd / Valet / mkcert HTTPS works
    // for local testing. Otherwise Node's fetch and its bundled CA list.
    const agentFetch = (input: string, init: RequestInit) => (developerMode ? net.fetch(input, init) : fetch(input, init));

    agent = new Agent({
      keystore,
      store,
      agentVersion: app.getVersion(),
      allowInsecureLocalNetwork: developerMode,
      fetch: agentFetch,
      biometryOnly: process.env.KUKUX_BIOMETRY_ONLY === '1',
      certificates,
      keyStorage: () => settings?.get().keyStorage ?? null,
      confirm: openConfirm,
      parentWindow: () => activeConfirm?.window.getNativeWindowHandle(),
      rfid,
      wedgeDevices: async () => (await keyboardReaders()).ids,
      onCardPrompt: showCardPrompt,
      cardRestartSignal: (jobId) => {
        const pending = confirms.get(jobId);
        if (!pending) return undefined;
        pending.cardRestart = new AbortController();
        return pending.cardRestart.signal;
      },
      cardSignal: (jobId) => {
        const pending = confirms.get(jobId);
        if (!pending) return undefined;
        pending.cardAbort ??= new AbortController();
        return pending.cardAbort.signal;
      },
      onPairLink: (link) => {
        const win = showMainWindow();
        // Certificate mode pairs on the password screen, without address or code fields
        // (certificate-password-pairing-plan.md §3.1).
        const certificate = settings?.get().keyStorage === 'pkcs12';
        const send = () => win.webContents.send(IPC.pairPrefill, { origin: link.origin, code: link.code, certificate });
        if (win.webContents.isLoading()) win.webContents.once('did-finish-load', send);
        else send();
      },
      onJobOutcome: handleOutcome,
      onServersChanged: broadcastStatus,
      // Only links Agent.openWebSession checked: https (or Developer mode's http) on the paired origin.
      openExternal: (url) => shell.openExternal(url),
      // To sign (send-for-signature-plan.md §4).
      onSignRequestNotice: (notice) =>
        notify(notice.title, notice.body, () => {
          if (notice.open) void openSignRequest(notice.open.serverId, notice.open.id);
          else showToSign();
        }),
      onSignRequestsChanged: () => {
        for (const win of BrowserWindow.getAllWindows()) win.webContents.send(IPC.signRequestsChanged);
        rebuildTray?.();
      },
      onAppMoved: (name) => notify(`${name} now signs through UPLB Signature.`, 'Its old pairing on this computer was removed.'),
      // Open moved a hub tab (send-for-signature-plan.html, "Open in your tab").
      onOpenedInTab: (request) => {
        void bringBrowserForward();
        notify('Opened in your UPLB Signature tab.', request.title);
      },
      onVerifyLink: () => showVerify(),
    });

    verifier = new PdfVerifier({
      // Paired apps only, in pairing order; plain-HTTP ones only in Developer mode, as for signing.
      targets: () =>
        store
          .list()
          .filter((s) => developerMode || s.origin.startsWith('https://'))
          .map((s) => ({ origin: s.origin, name: s.name })),
      anchors: store,
      fetch: agentFetch,
    });

    registerIpc();
    // Device types for older pairings, and revokes left over from an offline unpair.
    void agent.init().catch(() => {});
    setInterval(() => void agent?.retryRevokes().catch(() => {}), 60 * 60_000);
    // Browser sessions and "To sign": live updates where the hub broadcasts
    // them; this catches up either way, and gives the daily reminders.
    void agent
      .refreshOtherDevices(true)
      .then(() => agent?.refreshSignRequests())
      .catch(() => {});
    setInterval(
      () => {
        void agent
          ?.refreshSessions()
          .then((changed) => changed && broadcastStatus())
          .catch(() => {});
        void agent?.refreshSignRequests().catch(() => {});
      },
      5 * 60_000,
    );
    app.on('before-quit', () => {
      agent?.stopLiveUpdates();
      downloadsWatcher?.stop();
    });
    syncDownloadsWatcher();
    createTray();
    startUpdater(broadcastUpdate);

    const initial = linkFromArgv(process.argv);
    if (initial) pendingLinks.push(initial);
    const initialPdf = initial ? null : pdfFromArgv(process.argv);
    if (initialPdf) pendingFiles.push(path.resolve(initialPdf));
    for (const link of pendingLinks.splice(0)) void agent.handleLink(link);
    if (store.list().length === 0) showMainWindow();
    for (const file of pendingFiles.splice(0)) openFileFromOs(file);
  });

  // ── Windows ──

  function secureWebPreferences(): Electron.WebPreferences {
    return {
      preload: PRELOAD,
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true,
      spellcheck: false,
      devTools: DEV,
    };
  }

  function showMainWindow(): BrowserWindow {
    if (mainWindow && !mainWindow.isDestroyed()) {
      mainWindow.show();
      mainWindow.focus();
      return mainWindow;
    }
    mainWindow = new BrowserWindow({
      width: WINDOW_WIDTH,
      height: WINDOW_HEIGHT,
      useContentSize: true,
      backgroundColor: WINDOW_BACKGROUND,
      resizable: false,
      maximizable: false,
      fullscreenable: false,
      title: 'UPLB Signature',
      show: false,
      webPreferences: secureWebPreferences(),
    });
    mainWindow.removeMenu();
    void mainWindow.loadURL(appUrl('/status'));
    mainWindow.once('ready-to-show', () => mainWindow?.show());
    mainWindow.on('closed', () => {
      mainWindow = null;
      pairingAbort?.abort();
    });
    return mainWindow;
  }

  function openConfirm(request: ConfirmRequest, retry?: RetryReason): Promise<Approval> {
    // A wrong certificate password: ask again in the window that's already open (§4.3).
    if (retry) {
      const pending = confirms.get(request.job.uuid);
      if (!pending || pending.window.isDestroyed()) return Promise.resolve(false);
      return new Promise((resolve) => {
        pending.resolve = resolve;
        pending.decided = false;
        if (activeConfirm === pending) activeConfirm = null;
        sendJobState(request.job.uuid, { state: 'password_rejected', error: retry.error, code: retry.code, retryAt: retry.retryAt });
      });
    }
    return new Promise((resolve) => {
      const window = new BrowserWindow({
        width: WINDOW_WIDTH,
        height: WINDOW_HEIGHT,
        useContentSize: true,
        backgroundColor: WINDOW_BACKGROUND,
        resizable: false,
        minimizable: false,
        maximizable: false,
        fullscreenable: false,
        alwaysOnTop: true,
        title:
          request.job.purpose === 'login'
            ? 'Confirm sign-in'
            : request.job.purpose === 'web_session'
              ? 'Open in browser'
              : 'Confirm signing',
        show: false,
        webPreferences: secureWebPreferences(),
      });
      window.removeMenu();
      const pending: PendingConfirm = { request, window, resolve, decided: false };
      confirms.set(request.job.uuid, pending);

      const expiresIn = Date.parse(request.job.expires_at) - Date.now();
      const timer = setTimeout(() => decide(request.job.uuid, false), Number.isFinite(expiresIn) ? Math.max(expiresIn, 0) : 300_000);

      window.on('closed', () => {
        clearTimeout(timer);
        pending.cardAbort?.abort();
        if (pending.card?.timer) clearInterval(pending.card.timer);
        decide(request.job.uuid, false);
        confirms.delete(request.job.uuid);
        if (activeConfirm === pending) activeConfirm = null;
      });
      void window.loadURL(appUrl(`/confirm/${request.job.uuid}`));
      window.once('ready-to-show', () => {
        window.show();
        window.focus();
        app.focus();
      });
    });
  }

  function decide(jobId: string, approved: boolean, password?: string): void {
    const pending = confirms.get(jobId);
    if (!pending) return;
    // Decline while the window waits for the ID card: stop waiting; the job runner rejects the job.
    if (pending.decided && !approved && pending.card) {
      pending.cardAbort?.abort();
      return;
    }
    if (pending.decided) return;
    pending.decided = true;
    if (approved) {
      // Keep the window open as the parent of the Touch ID / Hello prompt,
      // or to ask again if the certificate password is wrong.
      activeConfirm = pending;
      const next: JobState = { state: password === undefined ? 'waiting_for_os_prompt' : 'signing' };
      pending.afterApprove = next;
      // A job that needs the card shows the card prompt first (showCardPrompt).
      if (!pending.request.job.rfid?.required || pending.cardRead) sendJobState(jobId, next);
    } else if (!pending.window.isDestroyed()) {
      pending.window.close();
    }
    pending.resolve(approved ? { approved, password } : false);
  }

  /**
   * The keyboard-type readers to listen to: the ones set up, and the ones
   * plugged in now that are card readers by their id or name
   * (looksLikeCardReader), which need no set-up. At most 8, the addon's limit.
   */
  async function keyboardReaders(): Promise<{ configured: string[]; detected: CardReaderView[]; ids: string[] }> {
    const configured = settings?.get().wedgeDevices ?? [];
    const detected = (await rfid.detectKeyboardReaders()).filter((r) => !configured.includes(r.id));
    return { configured, detected, ids: [...configured, ...detected.map((r) => r.id)].slice(0, 8) };
  }

  /**
   * The job runner waits for the ID card: show it in the job's window, with
   * the readers plugged in (re-read every 1.5 s). null: the card was read.
   */
  function showCardPrompt(jobId: string, prompt: CardPrompt | null): void {
    const pending = confirms.get(jobId);
    if (!pending) return;
    if (prompt === null) {
      if (pending.card?.timer) clearInterval(pending.card.timer);
      pending.card = undefined;
      pending.cardRead = true;
      sendJobState(jobId, pending.afterApprove ?? { state: 'waiting_for_os_prompt' });
      return;
    }
    const send = () => {
      const card = pending.card;
      if (!card) return;
      const { label, hint, bind, error } = card.prompt;
      sendJobState(jobId, { state: 'waiting_for_card', label, hint, bind, error, readers: card.readers, permission: card.permission });
    };
    // Plug and play: a keyboard-type reader plugged in mid-wait, or macOS's
    // permission allowed, restarts the wait so it listens to that reader too.
    const refreshReaders = async () => {
      const keyboard = await keyboardReaders();
      const readers = await rfid.listReaders(keyboard.ids).catch(() => [] as CardReaderView[]);
      const card = pending.card;
      if (!card) return;
      const pluggedKeyboard = readers.filter((r) => r.transport === 'hid_wedge').map((r) => r.id);
      let access = pluggedKeyboard.length > 0 ? rfid.inputMonitoring() : 'not_needed';
      // The macOS prompt, once per wait, the moment a keyboard-type reader needs it.
      if (access === 'unknown' && !card.asked) {
        card.asked = true;
        access = await rfid.requestInputMonitoring();
      }
      const permission = access === 'denied' || access === 'unknown' ? { appName: permissionAppName(), firstTime: access === 'unknown' } : undefined;
      const watched = JSON.stringify({ pluggedKeyboard, access });
      if (card.watched !== undefined && card.watched !== watched) pending.cardRestart?.abort();
      card.watched = watched;
      if (JSON.stringify([readers, permission]) !== JSON.stringify([card.readers, card.permission])) {
        card.readers = readers;
        card.permission = permission;
        send();
      }
    };
    if (pending.card) {
      pending.card.prompt = prompt;
    } else {
      pending.card = { prompt, readers: [] };
      pending.card.timer = setInterval(() => void refreshReaders(), 1500);
      void refreshReaders();
    }
    send();
  }

  function sendJobState(jobId: string, state: JobState): void {
    const pending = confirms.get(jobId);
    if (pending && !pending.window.isDestroyed()) pending.window.webContents.send(IPC.jobState, { id: jobId, ...state });
  }

  function handleOutcome(outcome: JobOutcome): void {
    if (outcome.result === 'ignored') return;
    const jobId = outcome.jobId;
    if (outcome.result === 'completed') sendJobState(jobId, { state: 'completed' });
    if (outcome.result === 'rejected') sendJobState(jobId, { state: 'rejected', reason: outcome.reason });
    if (outcome.result === 'failed') {
      sendJobState(jobId, { state: 'failed', error: outcome.error });
      if (outcome.code === 'agent_outdated') {
        notify('Update required', 'This app needs a newer agent. Updating…');
        void checkForUpdates({ background: true });
      } else if (outcome.code === 'not_paired') {
        // A sign-in from an app this computer isn't paired with: offer pairing.
        notify('Not paired', outcome.error);
        showMainWindow();
      } else if (!confirms.has(jobId)) {
        notify('Signing failed', outcome.error);
      }
    }
    const pending = confirms.get(jobId);
    if (pending && !pending.window.isDestroyed()) setTimeout(() => pending.window.isDestroyed() || pending.window.close(), 2500);
  }

  function notify(title: string, body: string, onClick?: () => void): void {
    if (!Notification.isSupported()) return;
    const notification = new Notification({ title, body });
    if (onClick) {
      liveNotifications.add(notification);
      const forget = () => liveNotifications.delete(notification);
      notification.on('click', () => {
        forget();
        onClick();
      });
      notification.on('close', forget);
    }
    notification.show();
  }

  /**
   * macOS: activate the default browser, so the tab the hub just moved is in
   * front if it is that window's active tab. A page can't take focus from
   * another app, and Windows has no way to raise another app's window.
   */
  async function bringBrowserForward(): Promise<void> {
    if (process.platform !== 'darwin') return;
    try {
      const browser = await app.getApplicationInfoForProtocol('https://');
      if (browser.path.endsWith('.app')) await shell.openPath(browser.path);
    } catch {
      // No default browser known: the notification says where it went.
    }
  }

  /** The main window at Verify a PDF (kukuxsign://verify, from a hub's Verify page). */
  function showVerify(): void {
    const fresh = !mainWindow || mainWindow.isDestroyed();
    const win = showMainWindow();
    if (process.platform === 'darwin') app.focus({ steal: true });
    if (fresh || win.webContents.isLoading()) win.webContents.once('did-finish-load', () => win.webContents.send(IPC.showVerify));
    else win.webContents.send(IPC.showVerify);
  }

  /** The main window at the "To sign" list. */
  function showToSign(): void {
    const fresh = !mainWindow || mainWindow.isDestroyed();
    const win = showMainWindow();
    if (fresh || win.webContents.isLoading()) win.webContents.once('did-finish-load', () => win.webContents.send(IPC.showToSign));
    else win.webContents.send(IPC.showToSign);
  }

  /** "Open" on a document: Touch ID / Hello, then the browser at the document. */
  async function openSignRequest(serverId: string, requestId: string): Promise<OpenWebSessionResult> {
    const outcome = await agent!.openSignRequest(serverId, requestId);
    const result = openResult(serverId, outcome);
    if (!result.ok && !result.declined && result.code !== 'in_progress' && !BrowserWindow.getFocusedWindow()) {
      notify('Couldn\u2019t open the document', result.error);
    }
    return result;
  }

  /** What an "Open in browser" job came to, for the window; also refreshes the session list after. */
  function openResult(serverId: string, outcome: JobOutcome): OpenWebSessionResult {
    // A certificate pairing approved in the confirm window: show the result there too.
    if (outcome.result !== 'ignored' && confirms.has(outcome.jobId)) handleOutcome(outcome);
    // The browser signs in once it opens the link: read the list again shortly after.
    if (outcome.result === 'completed') {
      setTimeout(
        () =>
          void agent
            ?.refreshSessions(serverId)
            .then((changed) => changed && broadcastStatus())
            .catch(() => {}),
        5_000,
      );
      return { ok: true };
    }
    if (outcome.result === 'rejected') return { ok: false, error: 'Cancelled.', declined: true };
    if (outcome.result === 'ignored') return { ok: false, error: 'Already opening.', code: 'in_progress' };
    if (outcome.code === 'agent_outdated') void checkForUpdates({ background: true });
    return { ok: false, error: outcome.error, code: outcome.code };
  }

  function createTray(): void {
    const icon = nativeImage.createFromPath(path.join(APP_ROOT, 'build', 'tray', 'trayTemplate.png'));
    icon.setTemplateImage(true);
    tray = new Tray(icon);
    tray.setToolTip('UPLB Signature');
    const rebuild = () => {
      const toSign = agent?.signRequests().length ?? 0;
      tray?.setToolTip(toSign > 0 ? `UPLB Signature · ${toSign} to sign` : 'UPLB Signature');
      tray?.setContextMenu(
        Menu.buildFromTemplate([
          ...(toSign > 0 ? [{ label: `${toSign} to sign`, click: () => showToSign() }, { type: 'separator' as const }] : []),
          { label: 'Open', click: () => showMainWindow() },
          { label: 'Verify a PDF…', click: () => void chooseFromTray() },
          {
            label: 'Check for updates',
            click: () => {
              showMainWindow();
              void checkForUpdates();
            },
          },
          { type: 'separator' },
          {
            label: 'Start at login',
            type: 'checkbox',
            checked: app.getLoginItemSettings().openAtLogin,
            click: (item) => {
              app.setLoginItemSettings({ openAtLogin: item.checked });
              rebuild();
            },
          },
          { type: 'separator' },
          { label: 'Quit', role: 'quit' },
        ]),
      );
    };
    rebuildTray = rebuild;
    rebuild();
    if (process.platform === 'win32') tray.on('click', () => showMainWindow());
  }

  function broadcastStatus(): void {
    for (const win of BrowserWindow.getAllWindows()) win.webContents.send(IPC.statusChanged);
  }

  function broadcastUpdate(update: UpdateView): void {
    for (const win of BrowserWindow.getAllWindows()) win.webContents.send(IPC.updateChanged, update);
  }

  /** Turning it on is confirmed here, in the main process, not by the page. */
  async function setDeveloperMode(on: boolean): Promise<void> {
    if (DEV || on === developerMode) return;
    if (on) {
      const options: Electron.MessageBoxOptions = {
        type: 'warning',
        message: 'Turn on Developer mode?',
        detail:
          'Allows pairing with apps on this computer or your local network over plain HTTP, for testing. ' +
          'Traffic to those apps is not encrypted.',
        buttons: ['Turn on', 'Cancel'],
        defaultId: 1,
        cancelId: 1,
      };
      const { response } = mainWindow ? await dialog.showMessageBox(mainWindow, options) : await dialog.showMessageBox(options);
      if (response !== 0) return;
    }
    developerMode = on;
    agent!.setAllowInsecureLocalNetwork(on);
    await settings!.update({ developerMode: on });
    broadcastStatus();
  }

  // ── Key storage and certificates (pkcs12-key-storage-plan.md §6.3, §7) ──

  function keyStorageView(caps: Capabilities): KeyStorageView {
    const summaries = agent!.certificateSummaries();
    const active = summaries.find((c) => c.active) ?? null;
    return {
      selected: settings!.get().keyStorage,
      platform: {
        available: caps.hardware,
        label: process.platform === 'win32' ? 'TPM' : 'Secure Enclave',
      },
      certificatesSupported: caps.pkcs12,
      certificate: active ? certificateView(active) : null,
      olderCertificates: summaries.filter((c) => !c.active).map(certificateView),
    };
  }

  async function setKeyStorage(storage: KeySource): Promise<void> {
    await settings!.update({ keyStorage: storage });
    broadcastStatus();
  }

  function dropCertificateFile(): void {
    certificateFile?.data.fill(0);
    certificateFile = null;
  }

  function takeCertificateFile(token: string): Buffer | null {
    if (!certificateFile || certificateFile.token !== token) return null;
    if (Date.now() > certificateFile.expires) {
      dropCertificateFile();
      return null;
    }
    return certificateFile.data;
  }

  async function chooseCertificateFile(): Promise<CertificateFileResult | null> {
    const options: Electron.OpenDialogOptions = {
      title: 'Choose your certificate',
      buttonLabel: 'Choose',
      properties: ['openFile'],
      filters: [{ name: 'Certificate (PKCS#12)', extensions: ['p12', 'pfx'] }],
    };
    const picked = mainWindow ? await dialog.showOpenDialog(mainWindow, options) : await dialog.showOpenDialog(options);
    const file = picked.filePaths[0];
    if (picked.canceled || !file) return null;
    const stat = await fs.stat(file).catch(() => null);
    if (!stat?.isFile()) return { ok: false, error: "That file can't be read.", code: 'E_BAD_FILE' };
    if (stat.size === 0 || stat.size > MAX_CERTIFICATE_FILE) {
      return { ok: false, error: "That doesn't look like a certificate file (.p12 or .pfx).", code: 'E_BAD_FILE' };
    }
    dropCertificateFile();
    certificateFile = {
      token: randomBytes(16).toString('hex'),
      name: path.basename(file),
      data: await fs.readFile(file),
      expires: Date.now() + CERTIFICATE_FILE_TTL_MS,
    };
    return { ok: true, token: certificateFile.token, fileName: certificateFile.name };
  }

  // ── Verify a PDF ──

  /** Reads and checks a file in this process; the page gets the verdict and a token, never the bytes or path. */
  async function verifyFile(filePath: string): Promise<VerifyResult> {
    const fileName = typeof filePath === 'string' ? path.basename(filePath) : '';
    try {
      const file = await readPdfFile(filePath);
      const report = await verifier!.verify(file.bytes);
      return { ok: true, token: rememberVerifiedFile(filePath), fileName: file.name, size: file.size, ...report };
    } catch (err) {
      if (err instanceof PdfFileError) return { ok: false, error: err.message, code: err.code, fileName };
      return { ok: false, error: "That file couldn't be checked.", code: 'unreadable', fileName };
    }
  }

  function rememberVerifiedFile(filePath: string): string {
    const token = randomBytes(16).toString('hex');
    verifiedFiles.set(token, filePath);
    while (verifiedFiles.size > MAX_VERIFIED_FILES) verifiedFiles.delete(verifiedFiles.keys().next().value!);
    return token;
  }

  // ── Signed downloads (send-for-signature-plan.html, "Verify") ──

  /** Starts or stops watching Downloads to match the setting. */
  function syncDownloadsWatcher(): void {
    const on = settings?.get().offerVerifyDownloads !== false;
    if (!on) {
      downloadsWatcher?.stop();
      return;
    }
    downloadsWatcher ??= new DownloadsWatcher({
      dir: app.getPath('downloads'),
      onSignedPdf: (file) => {
        notify(`${file.name} is signed. Verify it?`, 'Just downloaded. Click to check it.', () => openFileFromOs(file.path));
        broadcastVerifyPrefs();
      },
    });
    downloadsWatcher.start();
  }

  async function verifyPrefs(): Promise<VerifyPrefs> {
    const recent = (downloadsWatcher?.recent() ?? []).map((file) => {
      const token = randomBytes(16).toString('hex');
      recentTokens.set(token, file.path);
      return { token, name: file.name, at: file.at };
    });
    while (recentTokens.size > MAX_VERIFIED_FILES) recentTokens.delete(recentTokens.keys().next().value!);
    return {
      offerDownloads: settings?.get().offerVerifyDownloads !== false,
      watching: downloadsWatcher?.running === true,
      recent,
      quickAction: process.platform !== 'darwin' ? 'unsupported' : (await quickActionInstalled()) ? 'installed' : 'available',
    };
  }

  function broadcastVerifyPrefs(): void {
    for (const win of BrowserWindow.getAllWindows()) win.webContents.send(IPC.verifyPrefsChanged);
  }

  /** A PDF opened with the agent from Finder / Explorer: show the window, then the verdict. */
  function openFileFromOs(filePath: string): void {
    if (!verifier) {
      pendingFiles.push(filePath);
      return;
    }
    const id = ++verifyRequests;
    const win = showMainWindow();
    if (process.platform === 'darwin') app.focus({ steal: true });
    const send = (channel: string, payload: unknown) => {
      if (win.isDestroyed()) return;
      if (win.webContents.isLoading()) win.webContents.once('did-finish-load', () => win.webContents.send(channel, payload));
      else win.webContents.send(channel, payload);
    };
    send(IPC.verifyRequested, { id, fileName: path.basename(filePath) });
    void verifyFile(filePath).then((result) => send(IPC.verifyFinished, { id, result }));
  }

  async function choosePdf(): Promise<string | null> {
    const options: Electron.OpenDialogOptions = {
      title: 'Choose a PDF to verify',
      buttonLabel: 'Verify',
      properties: ['openFile'],
      filters: [{ name: 'PDF document', extensions: ['pdf'] }],
    };
    const picked = mainWindow ? await dialog.showOpenDialog(mainWindow, options) : await dialog.showOpenDialog(options);
    return picked.canceled ? null : (picked.filePaths[0] ?? null);
  }

  async function chooseFromTray(): Promise<void> {
    const file = await choosePdf();
    if (file) openFileFromOs(file);
  }

  // ── IPC (§7.1): only from our own bundled pages ──

  function trusted(event: IpcMainInvokeEvent): boolean {
    const url = event.senderFrame?.url ?? '';
    return url.startsWith(`${APP_ORIGIN}/index.html`);
  }

  function handle<A extends unknown[], R>(channel: string, fn: (...args: A) => Promise<R> | R): void {
    ipcMain.handle(channel, (event, ...args) => {
      if (!trusted(event)) throw new Error('untrusted sender');
      return fn(...(args as A));
    });
  }

  function registerIpc(): void {
    handle(IPC.getStatus, async (): Promise<StatusView> => {
      // Other devices load in the background; the window refreshes when they arrive.
      void agent!
        .refreshOtherDevices()
        .then((changed) => changed && broadcastStatus())
        .catch(() => {});
      const capabilities = await agent!.capabilities();
      return {
        version: app.getVersion(),
        platform: process.platform === 'darwin' ? 'macos' : process.platform === 'win32' ? 'windows' : 'other',
        capabilities,
        servers: agent!.servers(),
        pendingRevokes: agent!.pendingRevokes(),
        keyStorage: keyStorageView(capabilities),
        developerMode: { on: developerMode, locked: DEV },
      };
    });

    handle(IPC.previewPairing, async (input: { origin: string; code: string }): Promise<PairingPreviewResult> => {
      try {
        const preview = await agent!.previewPairing(String(input.origin), String(input.code));
        return {
          ok: true,
          preview: {
            serverName: preview.serverName,
            origin: preview.origin,
            host: new URL(preview.origin).host,
            userName: preview.userName,
            certificateName: preview.certificateName ?? '',
            repair: preview.repair,
          },
        };
      } catch (err) {
        if (err instanceof PairingError) {
          devicesPage = err.manageUrl ?? null;
          return { ok: false, error: err.message, code: err.code, manageUrl: err.manageUrl };
        }
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    });

    handle(IPC.switchKeyStorage, async (storage: unknown, opts?: { removeCertificate?: unknown }): Promise<SwitchResultView> => {
      const next: KeySource = storage === 'pkcs12' ? 'pkcs12' : 'platform';
      const result = await agent!.switchKeyStorage(next, { removeCertificate: opts?.removeCertificate === true });
      await setKeyStorage(next);
      return result;
    });

    handle(IPC.startPairing, async (input: { origin: string; code: string; password?: string }): Promise<PairingResult> => {
      pairingAbort?.abort();
      const abort = new AbortController();
      pairingAbort = abort;
      devicesPage = null;
      try {
        let rebound = false;
        const server = await agent!.pair(input.origin, input.code, {
          password: typeof input.password === 'string' ? input.password : undefined,
          signal: abort.signal,
          onProgress: (p) => {
            if (p.stage === 'paired') rebound = p.rebound;
            mainWindow?.webContents.send(IPC.pairingProgress, toProgressView(p));
          },
          // The password screen already said "pairing again replaces it" (§3.5): no second question.
          confirmRepair: typeof input.password === 'string' ? undefined : () =>
            new Promise<boolean>((resolve) => {
              repairAnswer = resolve;
              abort.signal.addEventListener('abort', () => resolve(false), { once: true });
            }),
        });
        return { ok: true, serverName: server.name, rebound };
      } catch (err) {
        if (err instanceof PairingError) {
          const blocking = err.serverId ? agent!.servers().find((s) => s.id === err.serverId) : undefined;
          devicesPage = err.manageUrl ?? null;
          return {
            ok: false,
            error: err.message,
            code: err.code,
            serverId: err.serverId,
            serverName: blocking?.name,
            manageUrl: err.manageUrl,
          };
        }
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      } finally {
        repairAnswer = null;
        if (pairingAbort === abort) pairingAbort = null;
      }
    });

    handle(IPC.cancelPairing, () => {
      pairingAbort?.abort();
    });

    handle(IPC.confirmRepair, (repair: boolean) => {
      const answer = repairAnswer;
      repairAnswer = null;
      answer?.(repair === true);
    });

    handle(IPC.getJob, (id: string): JobView | null => {
      const pending = confirms.get(id);
      if (!pending) return null;
      const { job, server } = pending.request;
      return {
        id: job.uuid,
        serverName: server.name,
        origin: server.origin,
        documentTitle: job.document.title,
        signerName: job.signer.name,
        purpose: job.purpose,
        expiresAt: job.expires_at,
        protection: server.protection,
        userPresence: server.userPresence,
        deviceType: server.deviceType ?? 'other',
        requestingApp: job.requesting_app?.name,
        // Only for their own purpose, so no other job can look like a sign-in.
        login:
          job.purpose === 'login' && job.login
            ? { matchCode: job.login.match_code, browser: job.login.browser ?? '', ip: job.login.ip ?? '', note: pending.request.note }
            : undefined,
        transfer: job.purpose === 'transfer' && job.transfer ? { name: job.transfer.name, device: job.transfer.device } : undefined,
        card: job.rfid?.required
          ? { label: cardLabel(job.rfid), hint: job.rfid.hint ?? undefined, bind: job.purpose === 'bind_card' }
          : undefined,
        certificateName: agent!.servers().find((s) => s.id === server.id)?.certificateName,
        passwordRequired: server.keySource === 'pkcs12',
      };
    });

    handle(IPC.approveJob, (id: string, opts?: { password?: unknown }) =>
      decide(id, true, typeof opts?.password === 'string' ? opts.password : undefined),
    );
    handle(IPC.rejectJob, (id: string) => decide(id, false));
    handle(IPC.unpair, (serverId: string, opts?: { offline?: unknown }) =>
      agent!.unpair(String(serverId), { offline: opts?.offline === 'remove' ? 'remove' : 'ask' }),
    );
    handle(IPC.retryRevokes, (origin: string) => agent!.retryRevokes(String(origin)));
    handle(IPC.openDevicesPage, async () => {
      if (devicesPage) await shell.openExternal(devicesPage);
    });
    handle(IPC.setDeveloperMode, (on: boolean) => setDeveloperMode(on === true));
    handle(IPC.getUpdate, () => getUpdateStatus());
    handle(IPC.checkForUpdates, () => checkForUpdates());
    handle(IPC.installUpdate, () => installUpdate());
    handle(IPC.openReleases, () => shell.openExternal(ALL_RELEASES_PAGE));
    handle(IPC.setKeyStorage, (storage: unknown) => setKeyStorage(storage === 'pkcs12' ? 'pkcs12' : 'platform'));
    handle(IPC.chooseCertificateFile, () => chooseCertificateFile());
    handle(IPC.inspectCertificate, async (input: { token?: unknown; password?: unknown }): Promise<CertificatePreviewResult> => {
      const data = takeCertificateFile(String(input?.token ?? ''));
      if (!data) return fileExpired();
      try {
        const preview = await agent!.inspectCertificate(data, String(input?.password ?? ''));
        return {
          ok: true,
          preview: {
            commonName: preview.commonName,
            organization: preview.organization,
            subject: preview.subject,
            issuerName: preview.issuerName,
            serialHex: preview.serialHex,
            notBefore: preview.notBefore,
            notAfter: preview.notAfter,
            fingerprint256: preview.fingerprint256,
            algorithm: preview.algorithm === 'RS256' ? `RSA ${preview.keyBits}` : 'ECDSA P-256',
            keyBits: preview.keyBits,
            pnpki: preview.pnpki,
            chain: preview.chain.map((der) => commonNameOf(der)),
            warnings: preview.warnings.map((w) => w.message),
            alreadyImported: preview.alreadyImported,
          },
        };
      } catch (err) {
        return certificateFailure(err);
      }
    });
    handle(IPC.importCertificate, async (input: { token?: unknown; password?: unknown }): Promise<CertificateImportResult> => {
      const data = takeCertificateFile(String(input?.token ?? ''));
      if (!data) return fileExpired();
      try {
        const imported = await agent!.importCertificate(data, String(input?.password ?? ''));
        dropCertificateFile();
        // Select it only when nothing would be unpaired; otherwise the chooser
        // asks first (certificate-password-pairing-plan.md §5.2).
        if (agent!.pairingsOutside('pkcs12').length === 0) await setKeyStorage('pkcs12');
        const summary = agent!.certificateSummaries().find((c) => c.id === imported.id)!;
        return { ok: true, certificate: certificateView(summary) };
      } catch (err) {
        return certificateFailure(err);
      }
    });
    handle(IPC.chooseAndVerifyPdf, async (): Promise<VerifyResult | null> => {
      const file = await choosePdf();
      return file ? verifyFile(file) : null;
    });
    // A path from a drop (preload, webUtils.getPathForFile). readPdfFile checks it: absolute, a file, ≤ 50 MB, %PDF-.
    handle(IPC.verifyPdf, (filePath: unknown) => verifyFile(typeof filePath === 'string' ? filePath : ''));
    handle(IPC.openVerifiedPdf, async (token: unknown): Promise<{ ok: boolean; error?: string }> => {
      const file = verifiedFiles.get(String(token));
      if (!file) return { ok: false, error: 'Check the file again to open it.' };
      const error = await shell.openPath(file);
      return error ? { ok: false, error } : { ok: true };
    });
    handle(IPC.getVerifyPrefs, () => verifyPrefs());
    handle(IPC.setOfferVerifyDownloads, async (on: unknown): Promise<VerifyPrefs> => {
      await settings!.update({ offerVerifyDownloads: on === true });
      syncDownloadsWatcher();
      return verifyPrefs();
    });
    // Only a file the watcher reported: the page holds a token, never a path.
    handle(IPC.verifyRecent, async (token: unknown): Promise<VerifyResult> => {
      const file = recentTokens.get(String(token));
      if (!file) return { ok: false, error: 'That file is no longer in the list.', code: 'not_found' };
      return verifyFile(file);
    });
    handle(IPC.installQuickAction, async (): Promise<{ ok: boolean; error?: string }> => {
      if (process.platform !== 'darwin') return { ok: false, error: 'Only on macOS.' };
      try {
        await installQuickAction(APP_BUNDLE_ID);
        return { ok: true };
      } catch {
        return { ok: false, error: 'The Quick Action couldn\u2019t be added.' };
      }
    });
    handle(IPC.removeCertificate, async (id: unknown): Promise<CertificateRemoveResult> => {
      try {
        await agent!.removeCertificate(String(id));
        return { ok: true };
      } catch (err) {
        return certificateFailure(err);
      }
    });

    // ── ID card readers (rfid-uplb-binding-plan.html) ──

    handle(IPC.getCardReaders, async (): Promise<CardReadersView> => {
      const keyboard = await keyboardReaders();
      const detected = keyboard.detected.map((r) => r.id);
      // Reading a keyboard-type reader needs macOS's permission; say so while one is plugged in.
      const access = keyboard.configured.length + detected.length > 0 ? rfid.inputMonitoring() : 'not_needed';
      const permission = access === 'denied' || access === 'unknown' ? { appName: permissionAppName(), firstTime: access === 'unknown' } : undefined;
      try {
        return { readers: await rfid.listReaders(keyboard.ids), keyboardReaders: keyboard.configured, detected, permission };
      } catch (err) {
        return { readers: [], keyboardReaders: keyboard.configured, detected, permission, error: err instanceof Error ? err.message : String(err) };
      }
    });
    handle(IPC.identifyKeyboardReader, async (): Promise<IdentifyReaderResult> => {
      const known = settings!.get().wedgeDevices;
      if (known.length >= MAX_WEDGE_DEVICES) {
        return { ok: false, code: 'too_many', error: `At most ${MAX_WEDGE_DEVICES} keyboard-type readers. Remove one first.` };
      }
      // The reader wait and the set-up share the addon's one card wait.
      if ([...confirms.values()].some((p) => p.card)) {
        return { ok: false, code: 'failed', error: 'Finish the signing request that is waiting for your card first.' };
      }
      // macOS: without Input Monitoring the set-up hears nothing. The page asks for it first.
      const access = rfid.inputMonitoring();
      if (access === 'denied' || access === 'unknown') {
        return { ok: false, code: 'permission', error: inputMonitoringHelp() };
      }
      identifyAbort?.abort();
      const abort = new AbortController();
      identifyAbort = abort;
      try {
        const reader = await rfid.identifyKeyboardReader({ timeoutMs: 30_000, signal: abort.signal });
        if (!reader) return { ok: false, code: 'timeout', error: 'No card number was typed by a reader. Tap the card again, or check the reader.' };
        await settings!.update({ wedgeDevices: [...known, reader.id] });
        return { ok: true, reader };
      } catch (err) {
        if (isRfidError(err, 'E_CANCELLED')) return { ok: false, code: 'cancelled', error: 'Cancelled.' };
        return { ok: false, code: 'failed', error: err instanceof Error ? err.message : String(err) };
      } finally {
        if (identifyAbort === abort) identifyAbort = null;
      }
    });
    handle(IPC.cancelIdentifyKeyboardReader, () => {
      identifyAbort?.abort();
    });
    handle(IPC.getInputMonitoring, (): InputMonitoringView => ({ state: rfid.inputMonitoring(), appName: permissionAppName() }));
    handle(IPC.allowInputMonitoring, async (): Promise<InputMonitoringView> => {
      let state = rfid.inputMonitoring();
      // Denied, though the switch may well be on: it can belong to an older copy
      // of this app (see resetInputMonitoring). Clear it, once per run, so the
      // fresh prompt below is for this copy.
      if (state === 'denied' && !inputMonitoringReset && (await resetInputMonitoring())) {
        inputMonitoringReset = true;
        state = rfid.inputMonitoring();
      }
      // The system prompt ("… would like to receive keystrokes"), whose Open
      // System Settings goes straight to the switch.
      if (state === 'unknown') state = await rfid.requestInputMonitoring();
      // Answered No for this copy: no prompt any more, so open Settings at Input Monitoring.
      else if (state === 'denied') await shell.openExternal(INPUT_MONITORING_SETTINGS);
      return { state, appName: permissionAppName() };
    });
    // macOS applies Input Monitoring to an app when it starts: after the switch
    // is turned on, a restart makes it count.
    handle(IPC.restartAgent, () => {
      app.relaunch();
      app.exit(0);
    });
    handle(IPC.openWebSession, async (serverId: unknown): Promise<OpenWebSessionResult> =>
      openResult(String(serverId), await agent!.openWebSession(String(serverId))),
    );
    handle(IPC.getSignRequests, () => agent!.signRequests());
    handle(IPC.openSignRequest, (serverId: unknown, requestId: unknown) => openSignRequest(String(serverId), String(requestId)));
    handle(IPC.endSessions, async (serverId: unknown, sid?: unknown): Promise<EndSessionsResult> => {
      try {
        return { ok: true, ended: await agent!.endSessions(String(serverId), typeof sid === 'string' ? sid : undefined) };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    });
    handle(IPC.removeKeyboardReader, async (id: unknown) => {
      await settings!.update({ wedgeDevices: settings!.get().wedgeDevices.filter((d) => d !== String(id)) });
    });
  }
}

/**
 * Where agent tokens are encrypted. Signed builds and Windows use safeStorage
 * (Keychain / DPAPI). Free macOS builds seal them to the Secure Enclave, so
 * the keychain never prompts after an update. A free build on a Mac without a
 * Secure Enclave falls back to safeStorage, which with the mock keychain only
 * obscures the token; it's still useless without the session key.
 */
function tokenCipher(sealer: Sealer): TokenCipher {
  if (AVOID_KEYCHAIN && sealer.sealingAvailable()) return sealedTokenCipher(sealer);
  return {
    isAvailable: () => safeStorage.isEncryptionAvailable(),
    encrypt: (plain) => safeStorage.encryptString(plain),
    decrypt: (cipher) => safeStorage.decryptString(cipher),
  };
}

const EXPIRY_WARNING_MS = 30 * 86_400_000;

function certificateView(c: CertificateSummary): CertificateView {
  return {
    id: c.id,
    commonName: c.commonName,
    organization: c.organization,
    subject: c.subject,
    issuer: c.issuer,
    issuerName: c.issuerName,
    serialHex: c.serialHex,
    notBefore: c.notBefore,
    notAfter: c.notAfter,
    fingerprint256: c.fingerprint256,
    pnpki: c.pnpki,
    protection: c.protection,
    userPresence: c.userPresence,
    active: c.active,
    usedBy: c.usedBy,
    expiresSoon: Date.parse(c.notAfter) - Date.now() < EXPIRY_WARNING_MS,
  };
}

function certificateFailure(err: unknown): CertificateErrorView {
  if (err instanceof CertificateError) return { ok: false, error: err.message, code: err.code };
  return { ok: false, error: err instanceof Error ? err.message : String(err) };
}

function fileExpired(): CertificateErrorView {
  return { ok: false, error: 'Choose the certificate file again.', code: 'file_expired' };
}

/** "CN=…" of a DER certificate, for the preview's chain list. Public data. */
function commonNameOf(der: Buffer): string {
  try {
    const subject = new X509Certificate(der).subject.split('\n');
    return subject.find((line) => line.startsWith('CN='))?.slice(3) ?? subject.join(', ');
  } catch {
    return 'Unreadable certificate';
  }
}

function toProgressView(p: PairingProgress): PairingProgressView {
  return p.stage === 'paired' ? { stage: 'paired', serverName: p.server.name, rebound: p.rebound } : p;
}
