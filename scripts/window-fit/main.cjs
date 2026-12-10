// Window-fit check (agent-window-and-unpair-sync-plan.md A4).
//
// Every agent window is a fixed 460 × 608 and its page never scrolls: only a
// view's .page-fill region may. This opens each view in a real window of that
// size, with the worst-case fixtures from preload.cjs, and fails when a page
// overflows or a block of it is clipped.
//
//   npm run build && npm run test:fit                 # on this platform's fonts
//   npm run test:fit -- --shots /tmp/fit              # also save a PNG per view
'use strict';

const path = require('node:path');
const fs = require('node:fs');
const { pathToFileURL } = require('node:url');
const { app, BrowserWindow } = require('electron');

const WIDTH = 460;
const HEIGHT = 608; // keep in step with src/main/index.ts WINDOW_HEIGHT
const ROOT = path.join(__dirname, '..', '..');
const INDEX = path.join(ROOT, 'dist', 'renderer', 'index.html');
const JOB_ID = '6f1c2a9e-3b7d-4c55-9a1e-0d2f8b7c4e11';

const shotsAt = process.argv.indexOf('--shots');
const shots = shotsAt > 0 ? process.argv[shotsAt + 1] : null;

/** name, route hash, and what to click once it has rendered. */
const SCENARIOS = [
  { name: 'status-empty' },
  { name: 'status-full' },
  { name: 'status-confirm-unpair', click: '.app-item .btn-sm', visible: '[role=alertdialog]' },
  { name: 'status-about', click: '.version-line .link-btn', root: '.dialog' },
  { name: 'storage-first' },
  { name: 'to-sign', click: '.tool-btn:nth-child(1)' },
  { name: 'card-reader', click: '.tool-btn:nth-child(3)' },
  { name: 'card-reader-permission', click: '.tool-btn:nth-child(3)', visible: '.notice' },
  { name: 'card-reader-restart', scenarioAs: 'card-reader-permission', click: ['.tool-btn:nth-child(3)', '.notice .btn-primary'], visible: '.notice' },
  { name: 'confirm-card-restart', scenarioAs: 'confirm-card', hash: `/confirm/${JOB_ID}`, click: '.notice .btn-primary', visible: '.notice' },
  { name: 'verify-landing', click: '.tool-btn:nth-child(2)' },
  { name: 'verify-report' },
  { name: 'pair', hash: '/pair' },
  { name: 'confirm-sign', hash: `/confirm/${JOB_ID}` },
  { name: 'confirm-sign-error', hash: `/confirm/${JOB_ID}` },
  { name: 'confirm-login', hash: `/confirm/${JOB_ID}` },
  { name: 'confirm-card', hash: `/confirm/${JOB_ID}` },
];

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Runs in the page: how far the page (or a dialog) overflows, and which of its blocks are cut off.
function measure(rootSelector, visibleSelector) {
  const root = document.querySelector(rootSelector);
  if (!root) return { error: `no ${rootSelector}` };
  const box = root.getBoundingClientRect();
  const style = getComputedStyle(root);
  const top = box.top + parseFloat(style.paddingTop);
  const bottom = box.bottom - parseFloat(style.paddingBottom);
  const name = (el) => `${el.tagName.toLowerCase()}${el.className ? `.${String(el.className).trim().split(/\s+/).join('.')}` : ''}`;
  const clipped = [...root.children]
    .filter((c) => getComputedStyle(c).position !== 'fixed' && getComputedStyle(c).display !== 'none')
    .filter((c) => {
      const r = c.getBoundingClientRect();
      return r.height > 0 && (r.bottom > bottom + 0.5 || r.top < top - 0.5);
    })
    .map(name);
  const fill = root.querySelector(':scope > .page-fill');
  // An element that must be on screen, not scrolled out of a list.
  let hidden = null;
  if (visibleSelector) {
    const el = document.querySelector(visibleSelector);
    const r = el?.getBoundingClientRect();
    const onScreen = (r && [...document.querySelectorAll('*')].filter((a) => a.contains(el) && a !== el && /(auto|scroll|hidden)/.test(getComputedStyle(a).overflowY)).every((a) => {
      const c = a.getBoundingClientRect();
      return r.top >= c.top - 0.5 && r.bottom <= c.bottom + 0.5;
    }));
    if (!onScreen) hidden = visibleSelector;
  }
  return {
    hidden,
    overflow: Math.max(0, root.scrollHeight - root.clientHeight),
    clipped,
    fillScrolls: fill ? fill.scrollHeight > fill.clientHeight + 0.5 : false,
    windowHeight: window.innerHeight,
  };
}

async function run(scenario) {
  const win = new BrowserWindow({
    width: WIDTH,
    height: HEIGHT,
    useContentSize: true,
    show: false,
    webPreferences: { preload: path.join(__dirname, 'preload.cjs'), contextIsolation: false, sandbox: false },
  });
  try {
    const url = pathToFileURL(INDEX);
    url.search = `?s=${scenario.scenarioAs ?? scenario.name}`;
    url.hash = scenario.hash ?? '';
    await win.loadURL(url.href);
    await sleep(500);
    for (const selector of [scenario.click ?? []].flat()) {
      const clicked = await win.webContents.executeJavaScript(
        `(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.click(); return true; })()`,
      );
      if (!clicked) return { name: scenario.name, error: `nothing to click at ${selector}` };
      await sleep(500);
    }
    const result = await win.webContents.executeJavaScript(`(${measure.toString()})(${JSON.stringify(scenario.root ?? '.page')}, ${JSON.stringify(scenario.visible ?? null)})`);
    if (shots) {
      fs.mkdirSync(shots, { recursive: true });
      const image = await win.webContents.capturePage();
      fs.writeFileSync(path.join(shots, `${scenario.name}.png`), image.toPNG());
    }
    return { name: scenario.name, ...result };
  } finally {
    win.destroy();
  }
}

// One window per view: closing one must not quit before the next opens.
app.on('window-all-closed', () => {});

app.whenReady().then(async () => {
  if (!fs.existsSync(INDEX)) {
    console.error('dist/renderer is missing: run npm run build first.');
    app.exit(2);
    return;
  }
  let failed = 0;
  for (const scenario of SCENARIOS) {
    const r = await run(scenario).catch((err) => ({ name: scenario.name, error: String(err.message ?? err) }));
    const bad = r.error || r.hidden || r.overflow > 0 || r.clipped.length > 0 || (r.windowHeight && r.windowHeight !== HEIGHT);
    if (bad) failed++;
    const detail = r.error
      ? r.error
      : [
          r.overflow > 0 ? `overflows by ${r.overflow}px` : 'fits',
          r.clipped.length ? `clipped: ${r.clipped.join(', ')}` : '',
          r.hidden ? `${r.hidden} is out of view` : '',
          r.fillScrolls ? '(its .page-fill scrolls)' : '',
          r.windowHeight !== HEIGHT ? `window is ${r.windowHeight}px tall` : '',
        ]
          .filter(Boolean)
          .join(' ');
    console.log(`${bad ? '✗' : '✓'} ${r.name.padEnd(24)} ${detail}`);
  }
  if (shots) console.log(`Screenshots in ${shots}`);
  console.log(failed ? `\n${failed} view(s) don't fit ${WIDTH} × ${HEIGHT}.` : `\nEvery view fits ${WIDTH} × ${HEIGHT}.`);
  app.exit(failed ? 1 : 0);
});
