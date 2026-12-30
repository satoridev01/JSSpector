// Gives an app that drives a headless browser the one that is mounted at /jss-browser: loaded before the
// app with `--require`, and as a loader for the ES modules of Puppeteer. Only what starts a browser is
// changed. The app's own code, its pages and what it asks for stay as they are.
//
// Whatever program the app names (`executablePath`, a `channel`, another browser), it is not here.
// A browser that the app reaches over the network (`connect`) is a service beside it, like its database:
// one is started in its place. It runs on the Node of the project's image, which can be old.
'use strict';
const childProcess = require('child_process');
const fs = require('fs');
const Module = require('module');
const os = require('os');
const path = require('path');

const OURS = '/jss-browser/chrome';
const LIBRARY = /puppeteer|playwright|patchright/i;
// A browser is about 70 threads, and the container may have 256: two, and a third one while the app closes one.
const MOST_OPEN = 2;

const open = [];

function isOpen(browser) {
  try {
    if (typeof browser.isConnected === 'function') return browser.isConnected();
    return browser.connected !== false;
  } catch (error) {
    return false;
  }
}

// An app may leave its browser open when something goes wrong. The first one can be the one that all requests
// share: what is closed is the second, which an earlier request left behind.
async function makeRoom() {
  for (let index = open.length - 1; index >= 0; index--) {
    if (!isOpen(open[index])) open.splice(index, 1);
  }
  if (open.length < MOST_OPEN) return;
  const [left] = open.splice(1, 1);
  try { await left.close(); } catch (error) { /* it is gone */ }
}

function here(options) {
  const changed = Object.assign({}, options, { executablePath: OURS });
  delete changed.channel;
  delete changed.product;
  delete changed.firefoxUserPrefs;
  if (changed.browser) changed.browser = 'chrome';
  return changed;
}

function launching(launch) {
  return async function (options) {
    await makeRoom();
    const browser = await launch.call(this, here(options));
    // `puppeteer-extra` and its like call the launch of the library below them.
    if (open.indexOf(browser) < 0) open.push(browser);
    return browser;
  };
}

// The browser that stands for a service: the address that it listens at.
let service = null;
function started() {
  if (service) return service;
  service = new Promise((resolve, reject) => {
    const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'jss-browser-'));
    const child = childProcess.spawn(OURS, ['--headless', '--remote-debugging-port=0', '--user-data-dir=' + profile, 'about:blank'],
      { stdio: ['ignore', 'ignore', 'pipe'] });
    process.once('exit', () => { child.kill('SIGKILL'); });
    let said = '';
    child.stderr.on('data', (piece) => {
      said = (said + piece).slice(-20000);
      const address = /DevTools listening on (ws:\/\/\S+)/.exec(said);
      if (address) resolve(address[1]);
    });
    child.on('error', reject);
    child.on('exit', () => { service = null; reject(new Error('the browser ended: ' + said.slice(-500))); });
    child.unref();
    child.stderr.unref();
  });
  service.catch(() => { service = null; });
  return service;
}

function isHere(address) {
  return /^\w+:\/\/(?:[^/@]*@)?(?:localhost|127(?:\.\d+){3}|\[::1\]|0\.0\.0\.0)(?:[:/?]|$)/i.test(String(address));
}

// `connect(address)`: a browser that the app started itself listens on this machine.
async function connected(own, address, stand) {
  if (isHere(address)) {
    try { return await own(); } catch (error) { /* nobody listens there */ }
  }
  return stand(await started());
}

function change(target, name, make) {
  const own = target && target[name];
  if (typeof own !== 'function' || own.ofJss) return;
  const changed = make(own);
  changed.ofJss = true;
  try {
    Object.defineProperty(target, name, { value: changed, configurable: true, writable: true, enumerable: Object.prototype.propertyIsEnumerable.call(target, name) });
  } catch (error) { /* it stays as it is */ }
}

// The prototype of Puppeteer's class, or the object that an old version exports.
function puppeteer(target) {
  change(target, 'launch', launching);
  change(target, 'connect', (connect) => function (options) {
    const given = options || {};
    return connected(() => connect.call(this, options), given.browserWSEndpoint || given.browserURL, (address) => {
      const changed = Object.assign({}, options, { browserWSEndpoint: address });
      delete changed.browserURL;
      delete changed.transport;
      delete changed.channel;
      return connect.call(this, changed);
    });
  });
  change(target, 'executablePath', () => () => OURS);
}

// The types of browsers of Playwright: `chromium`, `firefox` and `webkit` share a class.
function playwright(exported) {
  const chromium = exported.chromium;
  for (const type of new Set([exported.firefox, exported.webkit, chromium])) {
    if (!type || typeof type.launch !== 'function') continue;
    const launch = type === chromium ? type.launch : (options) => chromium.launch(options);
    change(type, 'launch', () => (type === chromium ? launching(launch) : launch));
    change(type, 'launchPersistentContext', (own) => (folder, options) =>
      type === chromium ? own.call(type, folder, here(options)) : chromium.launchPersistentContext(folder, options));
    change(type, 'launchServer', (own) => (options) =>
      type === chromium ? own.call(type, here(options)) : chromium.launchServer(options));
    change(type, 'connect', (own) => (address, options) => {
      const given = typeof address === 'string' ? address : (address || {}).wsEndpoint;
      return connected(() => own.call(type, address, options), given, () => chromium.launch());
    });
    change(type, 'connectOverCDP', (own) => (address, options) => {
      const given = typeof address === 'string' ? address : (address || {}).endpointURL || (address || {}).wsEndpoint;
      return connected(() => own.call(type, address, options), given, (stand) => own.call(type, stand, options));
    });
    change(type, 'executablePath', () => () => OURS);
  }
}

function meet(exported) {
  if (!exported || (typeof exported !== 'object' && typeof exported !== 'function')) return;
  if (exported.PuppeteerNode && exported.PuppeteerNode.prototype) puppeteer(exported.PuppeteerNode.prototype);
  if (exported.chromium && typeof exported.chromium.launch === 'function') playwright(exported);
  // The package is one object before version 10, and the default export of an ES module that `require` loads.
  for (const whole of [exported.PuppeteerNode ? null : exported, exported.default]) {
    const names = ['launch', 'connect', 'defaultArgs'];
    if (whole && names.every((name) => typeof whole[name] === 'function')) puppeteer(whole);
  }
}

const load = Module._load;
Module._load = function (request) {
  const exported = load.apply(this, arguments);
  if (LIBRARY.test(String(request))) {
    try { meet(exported); } catch (error) { /* it stays as it is */ }
  }
  return exported;
};

// The ES modules of Puppeteer: the class is changed at the end of its own file.
Object.defineProperty(globalThis, '__jssPuppeteer', { value: (type) => puppeteer(type.prototype), configurable: true });
try {
  // The verifier's own small programs load no library.
  const program = String(process.argv[1] || '');
  if (typeof Module.register === 'function' && program && !/^\/jss-(?:[a-z]+-)?(?:driver|bridge|marker)\.js$/.test(program)) {
    Module.register(require('url').pathToFileURL('/jss-page-browser-loader.mjs').href);
  }
} catch (error) { /* CommonJS alone */ }
