'use strict';
// Runs the verifier's short commands in the container of an app, one after another, for as long as that runs. A `docker exec`
// takes longer than most of them, and starts a Node of its own. A line of the input is a command, a line of the output its
// answer: `code`, and `out` and `err` with one letter for each byte. A program runs in a thread that ends with it, so its
// arguments, its end and what it prints are its own.
const fs = require('fs');
const http = require('http');
const { Worker } = require('worker_threads');

// The thread of the next program has started when that comes.
const WAITS = "const { parentPort } = require('worker_threads'); require('http'); require('https'); globalThis.require = require;\n"
  + "parentPort.once('message', (told) => {\n"
  + "  process.argv = [process.argv[0]].concat(told.program || [], told.arguments || []);\n"
  + "  if (told.program) require(told.program); else (0, eval)(told.code);\n"
  + "});";
let next = null;
const thread = () => new Worker(WAITS, { eval: true, stdout: true, stderr: true, execArgv: [] });

function run(told) {
  return new Promise((resolve) => {
    const worker = next || thread();
    next = null;
    const out = [];
    const err = [];
    let code = 0;
    let left = 3;
    const over = () => { if (--left === 0) resolve({ code: code, out: Buffer.concat(out), err: Buffer.concat(err) }); };
    worker.stdout.on('data', (part) => out.push(Buffer.from(part)));
    worker.stderr.on('data', (part) => err.push(Buffer.from(part)));
    worker.stdout.on('end', over);
    worker.stderr.on('end', over);
    worker.on('error', (e) => err.push(Buffer.from(String((e && e.stack) || e) + '\n')));
    worker.on('exit', (status) => { code = status; over(); });
    worker.postMessage({ program: told.program, arguments: told.arguments, code: told.code });
  });
}

function remove(file) {
  try { fs.unlinkSync(file); } catch (e) { return e.code === 'ENOENT' ? 0 : 1; }
  return 0;
}

// What the marker says about its own requests.
const toMarker = new http.Agent({ keepAlive: true });
function said(url) {
  return new Promise((resolve) => {
    const over = (code, parts) => resolve({ code: code, out: Buffer.concat(parts), err: Buffer.alloc(0) });
    const request = http.get(url, { agent: toMarker, timeout: 2000 }, (answer) => {
      const parts = [];
      answer.on('data', (part) => parts.push(part));
      answer.on('end', () => over(answer.statusCode === 200 ? 0 : 1, parts));
      answer.on('error', () => over(1, []));
    });
    request.on('timeout', () => request.destroy());
    request.on('error', () => over(1, []));
  });
}

// What a request left in the file, each line behind `tag`. An app may answer before it reaches the sink, and may
// have passed the markers of other findings by then: the wait is for `token`.
async function left(file, tag, looks, token) {
  let text = '';
  for (let look = 0; look <= looks; look++) {
    if (look) await new Promise((later) => setTimeout(later, 25));
    try {
      const open = fs.openSync(file, 'r');
      const some = Buffer.alloc(65536);
      text = some.toString('latin1', 0, fs.readSync(open, some, 0, some.length, 0));
      fs.closeSync(open);
    } catch (e) { /* nothing yet */ }
    if (text && text.includes(token)) break;
  }
  return Buffer.from(text && text.replace(/\n$/, '').split('\n').map((line) => tag + line + '\n').join(''), 'latin1');
}

async function answer(told) {
  const none = Buffer.alloc(0);
  if (told.there) return { code: fs.existsSync(told.there) ? 0 : 1, out: none, err: none };
  if (told.exists) {
    let there = false;
    try { there = fs.statSync(told.exists).isFile(); } catch (e) { /* no */ }
    return { code: there ? 0 : 1, out: none, err: none };
  }
  if (told.read) {
    try { return { code: 0, out: fs.readFileSync(told.read), err: none }; } catch (e) { return { code: 1, out: none, err: Buffer.from('cat: ' + e.message + '\n') }; }
  }
  if (told.remove) return { code: remove(told.remove), out: none, err: none };
  if (told.ask) return said(told.ask);
  if (told.hits) remove(told.hits);
  const ran = told.program || told.code ? await run(told) : { code: 0, out: none, err: none };
  const file = told.hits || told.look;
  if (file) ran.err = Buffer.concat([ran.err, await left(file, told.tag, told.looks || 10, told.token || '')]);
  return ran;
}

function say(answered) {
  process.stdout.write(JSON.stringify({ code: answered.code, out: answered.out.toString('latin1'), err: answered.err.toString('latin1') }) + '\n');
}

let last = Promise.resolve();
let line = [];
process.stdin.on('data', (part) => {
  for (let at = part.indexOf(10); at >= 0; at = part.indexOf(10)) {
    const told = Buffer.concat(line.concat(part.subarray(0, at))).toString('utf8');
    line = [];
    part = part.subarray(at + 1);
    last = last.then(() => answer(JSON.parse(told))).then(say).then(() => { next = next || thread(); });
  }
  if (part.length) line.push(part);
});
process.stdin.on('end', () => process.exit(0));
next = thread();
process.stdout.write('ready\n');
