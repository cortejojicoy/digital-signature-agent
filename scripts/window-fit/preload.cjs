// window.agent for the window-fit check (agent-window-and-unpair-sync-plan.md A4).
//
// A stub of src/shared/ipc.ts AgentBridge that answers with the worst-case
// fixtures of one scenario, named by ?s= in the page's URL. Nothing here
// talks to the main process: the check only measures layout.
'use strict';

const scenario = new URLSearchParams(location.search).get('s') ?? 'status-empty';
const now = new Date('2026-12-04T10:12:00Z').toISOString();
const JOB_ID = '6f1c2a9e-3b7d-4c55-9a1e-0d2f8b7c4e11';

const certificate = (over = {}) => ({
  id: 'cert-1',
  commonName: 'JUAN MIGUEL DELA CRUZ SANTOS',
  organization: 'University of the Philippines Los Baños',
  subject: 'CN=JUAN MIGUEL DELA CRUZ SANTOS, O=University of the Philippines Los Baños, C=PH',
  issuer: 'CN=PNPKI Sub CA, O=DICT, C=PH',
  issuerName: 'PNPKI Sub CA',
  serialHex: '4f2a9c0e11d3',
  notBefore: '2025-01-10T00:00:00Z',
  notAfter: '2027-01-10T00:00:00Z',
  fingerprint256: 'AB'.repeat(32),
  pnpki: true,
  protection: 'software',
  userPresence: false,
  active: true,
  usedBy: ['UPLB Signature'],
  expiresSoon: false,
  ...over,
});

const server = (i, over = {}) => ({
  id: `server-${i}`,
  name: ['UPLB Signature', 'UPLB Academic Management Portal', 'UPLB Salary Documents'][i] ?? `App ${i}`,
  origin: ['https://signature.uplb.edu.ph', 'https://amp.uplb.edu.ph', 'https://salarydocs.uplb.edu.ph'][i] ?? `https://app${i}.test`,
  userName: 'Juan Miguel Dela Cruz Santos',
  deviceLabel: "Juan's MacBook Pro",
  protection: 'secure_enclave',
  userPresence: true,
  pairedAt: now,
  insecure: false,
  deviceType: 'macbook_pro',
  otherDevices: [],
  keySource: 'pkcs12',
  certificateName: 'JUAN MIGUEL DELA CRUZ SANTOS',
  ...over,
});

function status() {
  const base = {
    version: '1.4.0',
    platform: process.platform === 'win32' ? 'windows' : 'macos',
    capabilities: { hardware: true, userPresence: true, attestation: false },
    servers: [],
    pendingRevokes: [],
    keyStorage: {
      selected: 'platform',
      platform: { available: true, label: 'Secure Enclave' },
      certificatesSupported: true,
      certificate: null,
      olderCertificates: [],
    },
    developerMode: { on: false, locked: false },
  };
  switch (scenario) {
    case 'status-full':
    case 'status-confirm-unpair':
      return {
        ...base,
        servers: [
          server(0, { otherDevices: [{ label: 'Chrome on Windows', deviceType: 'desktop' }, { label: 'iPhone', deviceType: 'iphone' }] }),
          server(1),
          server(2),
        ],
        pendingRevokes: [{ origin: 'https://kiosk.uplb.edu.ph', serverName: 'UPLB Kiosk', queuedAt: now }],
        keyStorage: {
          ...base.keyStorage,
          selected: 'pkcs12',
          certificate: certificate({ usedBy: ['UPLB Signature', 'UPLB Academic Management Portal'] }),
          olderCertificates: [certificate({ id: 'cert-0', active: false, usedBy: ['UPLB Salary Documents'], notAfter: '2026-12-20T00:00:00Z', expiresSoon: true })],
        },
      };
    case 'storage-first':
      return { ...base, keyStorage: { ...base.keyStorage, selected: null } };
    default:
      return base;
  }
}

function job() {
  const login = scenario === 'confirm-login';
  return {
    id: JOB_ID,
    serverName: 'UPLB Signature',
    origin: 'https://signature.uplb.edu.ph',
    documentTitle:
      'Memorandum of Agreement between the University of the Philippines Los Baños and the Department of Science and Technology – Region IV-A on the Joint Research Programme, Revision 3 (final, for signature)',
    signerName: 'Juan Miguel Dela Cruz Santos',
    purpose: login ? 'login' : 'transfer',
    expiresAt: new Date(Date.now() + 300_000).toISOString(),
    protection: 'secure_enclave',
    userPresence: true,
    deviceType: 'macbook_pro',
    requestingApp: login ? undefined : 'UPLB Academic Management Portal',
    login: login ? { matchCode: '482913', browser: 'Chrome 131 on macOS', ip: '2001:db8:85a3::8a2e:370:7334', note: 'To check signers for “Accomplishment Report Sep 1–15, 2026 – Ana Reyes”' } : undefined,
    transfer: login ? undefined : { name: 'Juan Miguel Dela Cruz Santos', device: "Juan's MacBook Pro (macOS 15.1)" },
    certificateName: 'JUAN MIGUEL DELA CRUZ SANTOS',
    passwordRequired: true,
    card: login ? undefined : { label: 'UPLB ID', hint: '63F2', bind: false },
  };
}

const readers = {
  readers: [
    { id: 'ACS ACR122U PICC Interface 0', name: 'ACS ACR122U PICC Interface 0', transport: 'pcsc' },
    { id: 'Identiv uTrust 3700 F CL Reader 0', name: 'Identiv uTrust 3700 F CL Reader 0', transport: 'pcsc' },
    { id: 'ffff:0035', name: 'Sycreader RFID Technology Co., Ltd SYC ID&IC USB Reader', transport: 'hid_wedge' },
  ],
  keyboardReaders: ['08ff:0009'],
  detected: ['ffff:0035'],
  permission: scenario === 'card-reader-permission' ? { appName: 'Kukux Sign Agent', firstTime: false } : undefined,
};

const slots = ['Prepared by', 'Reviewed by', 'Noted by', 'Recommending approval', 'Approved by'].map((label, i) => ({
  slot: `s${i}`,
  label,
  state: i < 3 ? 'signed' : i === 3 ? 'declined' : 'pending',
  signer: i < 4 ? 'Juan Miguel Dela Cruz Santos' : null,
  signed_at: i < 3 ? now : null,
  certificate: i < 3 ? 'valid' : null,
}));

const report = {
  ok: true,
  token: 'token',
  fileName: 'MOA-UPLB-DOST-IVA-Joint-Research-Programme-rev3-final-signed.pdf',
  size: 1_482_113,
  verdict: 'in_progress',
  paired: true,
  issuer: 'UPLB Signature',
  trustIssuer: 'UPLB Signature',
  inspection: {
    sha256: 'ab'.repeat(32),
    signedRevisionSha256: 'cd'.repeat(32),
    signature: { intact: true, trusted: true, signer: 'Juan Miguel Dela Cruz Santos', signedAt: now, error: null, coversWholeFile: false },
    signatures: [],
  },
  record: {
    verdict: 'in_progress',
    issuer: 'UPLB Signature',
    document: { title: 'Memorandum of Agreement, UPLB and DOST IV-A, Joint Research Programme', version: 3, versions: 3, signed: 3, required: 5, status: 'in_progress' },
    slots,
  },
  lookupFailure: null,
};

const listeners = {};
const on = (name) => (cb) => {
  (listeners[name] ??= []).push(cb);
  return () => {};
};
const emit = (name, value) => (listeners[name] ?? []).forEach((cb) => cb(value));

window.addEventListener('load', () => {
  setTimeout(() => {
    if (scenario === 'confirm-card') {
      emit('jobState', {
        id: JOB_ID,
        state: 'waiting_for_card',
        label: 'UPLB ID',
        hint: '63F2',
        bind: false,
        error: 'This isn’t the ID bound to your signature (card 63F2). Tap that card.',
        readers: readers.readers,
        permission: { appName: 'Kukux Sign Agent', firstTime: false },
      });
    }
    if (scenario === 'confirm-sign-error') {
      emit('jobState', {
        id: JOB_ID,
        state: 'password_rejected',
        error: 'That isn’t the certificate password. 2 tries left before a 30-second wait.',
        code: 'E_BAD_PASSWORD',
      });
    }
    if (scenario === 'verify-report') {
      emit('verifyRequested', { id: 1, fileName: report.fileName });
      emit('verifyFinished', { id: 1, result: report });
    }
  }, 100);
});

const resolved = (v) => () => Promise.resolve(v);

window.agent = {
  getStatus: () => Promise.resolve(status()),
  startPairing: () => new Promise(() => {}),
  previewPairing: () => new Promise(() => {}),
  cancelPairing: resolved(undefined),
  confirmRepair: resolved(undefined),
  getJob: () => Promise.resolve(job()),
  approveJob: resolved(undefined),
  rejectJob: resolved(undefined),
  unpair: () => new Promise(() => {}),
  retryRevokes: resolved(undefined),
  openDevicesPage: resolved(undefined),
  setDeveloperMode: resolved(undefined),
  getUpdate: resolved({ state: 'available', release: { version: '1.5.0', name: '1.5.0', notes: '', url: '', publishedAt: now }, install: 'download' }),
  checkForUpdates: resolved(undefined),
  installUpdate: resolved(undefined),
  openReleases: resolved(undefined),
  setKeyStorage: resolved(undefined),
  switchKeyStorage: resolved({ unpaired: [], queued: [], failed: [] }),
  chooseCertificateFile: resolved(null),
  inspectCertificate: () => new Promise(() => {}),
  importCertificate: () => new Promise(() => {}),
  removeCertificate: resolved({ ok: true }),
  chooseAndVerifyPdf: resolved(null),
  verifyDroppedFile: () => new Promise(() => {}),
  openVerifiedPdf: resolved({ ok: true }),
  // Worst case for the Verify screen: three recent signed PDFs and the Quick Action button.
  getVerifyPrefs: () =>
    Promise.resolve({
      offerDownloads: true,
      watching: true,
      quickAction: 'available',
      recent: [
        { token: 'r1', name: 'IPCR Q3 2026 – Ana Reyes (signed).pdf', at: Date.now() },
        { token: 'r2', name: 'Accomplishment Report Sep 1–15, 2026.pdf', at: Date.now() },
        { token: 'r3', name: 'MOA with DOST.pdf', at: Date.now() },
      ],
    }),
  setOfferVerifyDownloads: () => new Promise(() => {}),
  verifyRecent: () => new Promise(() => {}),
  installQuickAction: resolved({ ok: true }),
  onVerifyPrefsChanged: on('verifyPrefsChanged'),
  openWebSession: () => new Promise(() => {}),
  endSessions: () => new Promise(() => {}),
  getSignRequests: () => Promise.resolve([]),
  openSignRequest: () => new Promise(() => {}),
  onSignRequestsChanged: on('signRequestsChanged'),
  onShowToSign: on('showToSign'),
  onShowVerify: on('showVerify'),
  getCardReaders: () => Promise.resolve(readers),
  identifyKeyboardReader: () => new Promise(() => {}),
  cancelIdentifyKeyboardReader: resolved(undefined),
  removeKeyboardReader: resolved(undefined),
  getInputMonitoring: () => Promise.resolve({ state: scenario === 'card-reader-permission' ? 'denied' : 'granted', appName: 'Kukux Sign Agent' }),
  restartAgent: resolved(undefined),
  allowInputMonitoring: () => Promise.resolve({ state: scenario === 'card-reader-permission' ? 'denied' : 'granted', appName: 'Kukux Sign Agent' }),
  onStatusChanged: on('statusChanged'),
  onPairingProgress: on('pairingProgress'),
  onPairPrefill: on('pairPrefill'),
  onJobState: on('jobState'),
  onUpdateChanged: on('updateChanged'),
  onVerifyRequested: on('verifyRequested'),
  onVerifyFinished: on('verifyFinished'),
};
