// The routes that a running app gives its framework, for a request of the verifier that met none.
//
// Loaded ahead of the app (`node --require`). It only watches: the framework's own function runs with
// what it was called with, its result or its error goes back as it came, and a fault of this file ends
// in this file. What was seen goes into one file for each process below /tmp, which the verifier reads.
//
// Express 5 keeps no path in what `use` makes, so the path is noted when `use` is called. The same for
// the line of the app that registers a route: it tells two routes with the same path apart.
//
// It runs on the Node of the project's image, which can be old: no newer syntax, no `node:` names.
'use strict';
const fs = require('fs');
const Module = require('module');
const net = require('net');

// A worker thread has the number of its process.
let thread = 0;
try { thread = require('worker_threads').threadId; } catch (e) {}
const FILE = '/tmp/jsspector-routes-' + process.pid + '-' + thread + '.json';
const MAX_ROUTERS = 1000;
const MAX_ROWS = 4000;
const MAX_PREFIXES = 8;
const MAX_DEPTH = 8;
const MAX_PATH = 300;
const MAX_TEXT = 1500;
const MAX_TEXTS = 400 * 1024;
const WAIT_MS = 25;

const later = setTimeout;
const soon = setImmediate;
const write = fs.writeFileSync;
const slice = Array.prototype.slice;
const textOf = Function.prototype.toString;

const seen = new WeakSet(); // modules and functions that are watched already
const routers = new Map(); // Express: a router, and what it was given
const routerOf = new WeakMap(); // Express: an app, and its router
const rows = []; // Fastify: each route with its whole path
const koa = new Map(); // Koa: a router, `true` when another one took its routes over
const placeOf = new WeakMap(); // Koa: a handler, and the lines that registered it
const servers = []; // what listens: one process may have an app for each of two ports
let places = 0;

// The lines of the app that made this call, nearest first. A stack costs time, the more so where the app
// maps each one to its own sources: none is taken for ever.
function place() {
  if ((places += 1) > MAX_ROWS) return [];
  const limit = Error.stackTraceLimit;
  let text = '';
  try {
    Error.stackTraceLimit = 30;
    text = String(new Error().stack);
  } finally {
    Error.stackTraceLimit = limit;
  }
  const lines = [];
  for (const line of text.split('\n')) {
    const at = /(?:^|[ (])(?:file:\/\/)?(\/[^()]*?):(\d+):\d+\)?$/.exec(line);
    if (!at || at[1] === __filename || /\/node_modules\/|^(\/tmp)?\/jss-/.test(at[1])) continue;
    let file = at[1];
    try { file = decodeURIComponent(file); } catch (e) {}
    lines.push(file.slice(0, MAX_PATH) + ':' + at[2]);
    if (lines.length === 3) break;
  }
  return lines;
}

// Runs `look` after each call of `owner[name]`, with what that was called on and with, and its result.
function watch(owner, name, look) {
  const given = owner && Object.getOwnPropertyDescriptor(owner, name);
  if (!given || typeof given.value !== 'function' || seen.has(given.value)) return;
  const own = given.value;
  const around = function () {
    const result = own.apply(this, arguments);
    try { look(this, arguments, result); changed(); } catch (e) {}
    return result;
  };
  for (const key of ['name', 'length']) {
    Object.defineProperty(around, key, { value: own[key], configurable: true });
  }
  seen.add(around);
  Object.defineProperty(owner, name, Object.assign(given, { value: around }));
}

function flat(list, into) {
  for (const one of list) {
    if (Array.isArray(one)) flat(one, into);
    else into.push(one);
  }
  return into;
}

// What `use` was given, read as Express reads it: paths, then handlers.
function given(args) {
  let first = args[0];
  while (Array.isArray(first) && first.length) first = first[0];
  const named = typeof first !== 'function';
  return {
    paths: named ? flat([args[0]], []) : ['/'],
    handlers: flat(slice.call(args, named ? 1 : 0), []),
  };
}

function known(router) {
  let one = routers.get(router);
  if (!one) {
    one = { routes: [], mounts: [], app: null };
    if (routers.size < MAX_ROUTERS) routers.set(router, one);
  }
  return one;
}

// An app may add routes for ever (one for each user, one for each reload).
function note(list, one) {
  if (list.length < MAX_ROWS) list.push(one);
}

function isRouter(it) {
  return typeof it === 'function' && Array.isArray(it.stack) && typeof it.handle === 'function';
}

function isApp(it) {
  return typeof it === 'function' && typeof it.handle === 'function' && typeof it.set === 'function';
}

// Express 4 and 5, and the `router` package on its own.
function watchExpress(Router, application) {
  const methods = Router.prototype && Router.prototype.route ? Router.prototype : Router;
  watch(methods, 'route', function (router, args, route) {
    note(known(router).routes, { path: args[0], route: route, at: place() });
  });
  watch(methods, 'use', function (router, args) {
    const it = given(args), at = place();
    for (const handler of it.handlers) {
      if (handler.name === 'mounted_app') continue;
      note(known(router).mounts, { paths: it.paths, to: handler, at: at });
    }
  });
  // An app of Express 5 makes its router when it is first asked for it, with the settings of that moment.
  // So it is only asked after a call that has just used it.
  for (const name of ['lazyrouter', 'route', 'use']) {
    watch(application, name, function (app, args) {
      const router = app._router || app.router;
      const one = known(router);
      one.app = app;
      routerOf.set(app, router);
      if (name !== 'use') return;
      const it = given(args);
      for (const handler of it.handlers) {
        if (isApp(handler)) note(one.mounts, { paths: it.paths, to: handler, at: [] });
      }
    });
  }
}

// Fastify, and others that find their routes with the same package.
function watchFindMyWay(Router) {
  watch(Router.prototype, 'on', function (router, args) {
    const context = args[4];
    const handler = context && typeof context.handler === 'function' ? context.handler : null;
    // Without one it is Fastify's own answer to a path that is none of the app's.
    if (handler) note(rows, row(flat([args[0]], []), args[1], place(), [handler], true, []));
  });
}

function watchKoa(Router) {
  watch(Router.prototype, 'register', function (router, args) {
    if (!koa.has(router) && koa.size < MAX_ROUTERS) koa.set(router, false);
    const at = place();
    for (const handler of flat([args[2]], [])) {
      if (typeof handler === 'function' && !placeOf.has(handler)) placeOf.set(handler, at);
    }
  });
  watch(Router.prototype, 'use', function (router, args) {
    if (!koa.has(router) && koa.size < MAX_ROUTERS) koa.set(router, false);
    for (const one of flat(slice.call(args), [])) if (one && one.router) koa.set(one.router, true);
  });
}

// The ports that an app is known to answer at: `app.listen(port)`, `http.createServer(app)`.
function portsOf(app) {
  const ports = [];
  for (const server of servers) {
    const own = app && server.listeners('request').indexOf(app) >= 0 && server.address();
    if (own && own.port) ports.push(own.port);
  }
  return ports;
}

// One route: its methods, path, lines and handlers' names, the beginning and the number of lines of its
// last handler's text, whether an app is known to serve it, and at which ports.
function row(methods, path, at, handlers, served, ports) {
  const upper = methods.map(function (name) { return String(name).toUpperCase(); });
  const any = upper.indexOf('_ALL') >= 0 || upper.length > 9;
  const last = handlers[handlers.length - 1];
  const names = handlers.map(function (one) { return String(one.name || '').replace(/^bound /, '').slice(0, 60); });
  const text = last ? textOf.call(last) : '';
  return {
    m: any ? ['ANY'] : upper, p: path, at: at, h: names.slice(-6), s: served, o: ports,
    b: text.slice(0, MAX_TEXT), n: text.split('\n').length,
  };
}

function join(prefix, path) {
  if (prefix === null || typeof path !== 'string') return null; // a regular expression names no path
  return prefix.replace(/\/+$/, '') + '/' + path.replace(/^\/+/, '');
}

function table() {
  const all = rows.slice();
  const above = new Map();
  routers.forEach(function (one, router) {
    for (const mount of one.mounts) {
      const inner = isRouter(mount.to) ? mount.to : routerOf.get(mount.to) || mount.to._router;
      if (!inner) continue;
      if (!above.has(inner)) above.set(inner, []);
      above.get(inner).push({ router: router, paths: mount.paths });
    }
  });
  // Every place that a router is mounted at: `['/api', app]`, without one when no app is up there.
  const prefixes = function (router, depth) {
    const found = [];
    for (const parent of (depth < MAX_DEPTH && above.get(router)) || []) {
      for (const before of prefixes(parent.router, depth + 1)) {
        for (const path of parent.paths) {
          if (found.length < MAX_PREFIXES) found.push([join(before[0], path), before[1]]);
        }
      }
    }
    return found.length ? found : [['', known(router).app]];
  };
  const add = function (router, methods, paths, at, handlers) {
    for (const prefix of prefixes(router, 0)) {
      const app = prefix[1], ports = portsOf(app);
      for (const path of paths) {
        if (all.length < MAX_ROWS) all.push(row(methods, join(prefix[0], path), at, handlers, !!app, ports));
      }
    }
  };
  routers.forEach(function (one, router) {
    for (const it of one.routes) {
      const byMethod = new Map();
      for (const layer of it.route.stack) {
        const method = layer.method || '_all';
        if (!byMethod.has(method)) byMethod.set(method, []);
        byMethod.get(method).push(layer.handle);
      }
      const paths = flat([it.path], []);
      // `app.all` registers its handler for each method there is.
      if (byMethod.size > 9) add(router, ['_ALL'], paths, it.at, byMethod.values().next().value);
      else byMethod.forEach(function (handlers, method) { add(router, [method], paths, it.at, handlers); });
    }
    for (const mount of one.mounts) {
      if (!isRouter(mount.to) && !isApp(mount.to)) add(router, ['USE'], mount.paths, mount.at, [mount.to]);
    }
  });
  koa.forEach(function (taken, router) {
    if (taken) return;
    for (const layer of router.stack) {
      const last = layer.stack[layer.stack.length - 1];
      if (!layer.methods.length || all.length >= MAX_ROWS) continue;
      all.push(row(layer.methods, layer.path, placeOf.get(last) || [], layer.stack, true, []));
    }
  });
  let texts = 0;
  for (const one of all) {
    if ((texts += one.b.length) > MAX_TEXTS) one.b = '';
    // Without a path that can be named it is a route all the same.
    if (typeof one.p !== 'string' || one.p.length > MAX_PATH) one.p = '';
  }
  return all;
}

let waits = false;
let next = 0;
let last = '';

function save() {
  waits = false;
  const started = Date.now();
  try {
    const text = JSON.stringify(table());
    if (text !== last) write(FILE, (last = text) + '\n');
  } catch (e) {}
  // An app with thousands of routes is not held up: at most a tenth of its time goes into this.
  next = Date.now() + Math.max(WAIT_MS, 10 * (Date.now() - started));
}

// Writes the table after what the app does now: before it can answer a request, when that is all its
// routes, and else a moment after each of the changes that follow. No process waits for that moment.
function changed() {
  if (waits) return;
  waits = true;
  const pause = next - Date.now();
  if (pause <= 0) return soon(save);
  const timer = later(save, pause);
  if (timer && timer.unref) timer.unref();
}

// Named as in `require('express')`, or by its file, as an ECMAScript module's import names it here.
const FRAMEWORK = /(?:^|[\\/]node_modules[\\/])(express|router|find-my-way|koa-router|@koa[\\/]router)(?=[\\/]|$)/;

function look(request, exports) {
  const name = FRAMEWORK.exec(request);
  if (!name || !exports || seen.has(exports)) return;
  seen.add(exports);
  const Router = exports.Router || exports.default || exports;
  const methods = Router.prototype || {};
  if (name[1] === 'express') watchExpress(exports.Router, exports.application);
  else if (name[1] === 'router') watchExpress(exports);
  else if (methods.lookup) watchFindMyWay(Router);
  else if (methods.register) watchKoa(Router);
}

try {
  watch(net.Server.prototype, 'listen', function (server) {
    note(servers, server);
    server.once('listening', changed);
  });
} catch (e) {}

const load = Module._load;
Module._load = function (request) {
  const exports = load.apply(this, arguments);
  try { look(String(request), exports); } catch (e) {}
  return exports;
};
