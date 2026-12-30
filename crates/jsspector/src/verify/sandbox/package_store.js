// The packages that a project's lock file names, from one store for all projects on this computer.
//
//   node jss-store.js lock <folder> <name>...  copies the lock files of these names to the folder: those that the
//                                              package manager reads here, which in a workspace lie further up.
//                                              Fails when there is none
//   node jss-store.js need <folder>            for a project without one: writes what it depends on to the folder.
//                                              Fails when that is more than versions of the registry
//   node jss-store.js fetch <store> <folder> [<program>@<version>] [--kept]
//                                              downloads what the lock file names and the store lacks, and the
//                                              program, and leaves all of it in the folder too; `--kept`: of the
//                                              lock file only what the store has, for an install of a part of it
//   node jss-store.js use <folder> [program]   copies what it names (or only the program) to where the package
//                                              manager looks first
//   node jss-store.js serve <folder> <file>    answers as the registry, and writes its address to the file: for
//                                              pnpm and Bun, which have no place where downloaded files wait for them
//   node jss-store.js with <command>...        runs the command beside a registry that has all that the stock of this
//                                              computer has (see the door below), in the place of all of the above
//
// The store has the layout of npm's own cache: the name of a file is the hash of its contents.
// `fetch` is its only writer. It runs no code of the project and files a package only under the
// hash that its contents have, so a project can add a package but not change what another one gets.
// `use` and `serve` run beside the project's install scripts. They see the folder, read-only, and never
// the store, and check the hash again. Whatever is missing or wrong, the package manager downloads
// itself, as without a store.
//
// Many lock files of npm name packages without a hash or an address: npm then asks the registry for all versions
// of each, a large document, on every install. `fetch` takes such a package by its name and version, notes the
// hash of what the registry gave, and `use` writes both into the project's lock file.
//
// Where there is no lock file, `fetch` lets npm make one from what `need` wrote: names and versions, nothing that
// npm would run or fetch from elsewhere. The registry's documents, tens of megabytes for one project, stay in the
// store, and `use` gives the project the lock file.
//
// yarn 1 downloads the parts of a program for every platform, hundreds of megabytes, looks into each, and leaves
// out those that are not for this one. `use` gives it an empty package in place of each of them. npm installs the
// parts for both C libraries, tens of megabytes each, where the lock file does not say which one they are for:
// `use` writes that into it.
//
// It runs on the Node of the project's image, which can be old: no newer syntax, no `node:` names.
'use strict';
const childProcess = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const http = require('http');
const https = require('https');
const net = require('net');
const os = require('os');
const path = require('path');
const zlib = require('zlib');

const REGISTRY = 'https://registry.npmjs.org';
const YARN_MIRROR = '/tmp/jss-yarn-mirror';
const STRENGTH = ['sha512', 'sha384', 'sha256', 'sha1'];
const PARALLEL = 8;
const IDLE_MS = 60 * 1000;
const TOTAL_MS = 25 * 60 * 1000;
const MAX_FILE = 200 * 1024 * 1024;
const MAX_TOTAL = 1536 * 1024 * 1024;

function read(name) {
  try { return fs.readFileSync(name, 'utf8'); } catch (e) { return null; }
}

function makeDir(dir) {
  if (fs.existsSync(dir)) return;
  makeDir(path.dirname(dir));
  try { fs.mkdirSync(dir); } catch (e) { if (e.code !== 'EEXIST') throw e; }
}

// The strongest hash an `integrity` names, as npm chooses it: { algorithm, hex }.
function strongest(integrity) {
  const parts = String(integrity || '').trim().split(/\s+/);
  for (const algorithm of STRENGTH) {
    for (const part of parts) {
      const match = /^(sha\d+)-([A-Za-z0-9+/]+={0,2})/.exec(part);
      if (match && match[1] === algorithm) {
        const hex = Buffer.from(match[2], 'base64').toString('hex');
        const size = { sha512: 128, sha384: 96, sha256: 64, sha1: 40 }[algorithm];
        if (hex.length === size) return { algorithm: algorithm, hex: hex };
      }
    }
  }
  return null;
}

function contentPath(cache, hash) {
  return path.join(cache, '_cacache', 'content-v2', hash.algorithm,
    hash.hex.slice(0, 2), hash.hex.slice(2, 4), hash.hex.slice(4));
}

// `os`, `cpu` and `libc` of a package as npm reads them: a list of names, or of names with `!`.
function allows(list, value) {
  if (!Array.isArray(list) || !list.length) return true;
  if (list.some((item) => item === '!' + value)) return false;
  return list.every((item) => String(item)[0] === '!') || list.indexOf(value) >= 0 || list.indexOf('any') >= 0;
}

// The C library of this system: `musl` on Alpine, else `glibc`, as in all images of this tool.
const LIBC = (() => {
  if (process.platform !== 'linux') return null;
  try { return (process.report.getReport().header || {}).glibcVersionRuntime ? 'glibc' : 'musl'; } catch (e) { return null; }
})();

function forOtherLibc(name) {
  const words = name.toLowerCase().split(/[^a-z0-9]+/);
  return LIBC === 'glibc' && words.some((word) => word === 'musl' || word === 'linuxmusl' || word === 'musleabihf');
}

// Lock files of yarn do not say which platform a package is for; its name does (`@esbuild/win32-x64`).
function namedForAnother(name) {
  if (forOtherLibc(name)) return true;
  const words = name.toLowerCase().split(/[^a-z0-9]+/);
  const systems = ['darwin', 'macos', 'win32', 'windows', 'freebsd', 'netbsd', 'openbsd', 'openharmony', 'sunos', 'android', 'aix', 'linux', 'wasm32'];
  const processors = ['x64', 'arm64', 'aarch64', 'arm', 'ia32', 'x86', 'ppc64', 'ppc64le', 's390x', 'riscv64', 'loong64', 'mips64el', 'universal'];
  const system = words.filter((word) => systems.indexOf(word) >= 0);
  if (!system.length) return false;
  // `bun-linux-aarch64-android` is not for the Linux of a container.
  if (process.platform === 'linux' && system.indexOf('android') >= 0) return true;
  // `esbuild-linux-64` and `workerd-linux-64` are older names for x64.
  const processor = words.map((word) => ({ 64: 'x64', 32: 'ia32' }[word] || word)).filter((word) => processors.indexOf(word) >= 0);
  const ours = process.arch === 'arm64' ? ['arm64', 'aarch64'] : [process.arch];
  return system.indexOf(process.platform) < 0 || (processor.length > 0 && !processor.some((word) => ours.indexOf(word) >= 0));
}

// Whether a package file is a part of a program that no verification runs, for its platform: the command lines of
// coding agents, 170 MB each, and tools that only check code. And every part for the other C library, of which not all
// lock files say that. The programs name them as optional: `standIns` and `lighter` leave them out of a lock file.
const NOT_RUN = new RegExp('^/(?:' + [
  '@anthropic-ai/claude-(?:code|agent-sdk)-[\\w-]+/-/',
  '@openai/codex(?:-[\\w-]+)?/-/codex[\\w-]*-\\d[\\w.]*-(?:linux|darwin|win32)-',
  '@github/copilot-(?:linux|darwin|win32)[\\w-]*/-/',
  '@google/gemini-cli-(?:linux|darwin|win32)[\\w-]*/-/',
  'opencode-(?:linux|darwin|windows)[\\w-]*/-/',
  '@biomejs/cli-[\\w-]+/-/',
  '@typescript/native-preview-[\\w-]+/-/',
  '@oxlint/[\\w-]+/-/',
  '@supabase/cli-(?:linux|darwin|windows)[\\w-]*/-/',
  '@vercel/vc-native-[\\w-]+/-/',
  '@oxlint-tsgolint/[\\w-]+/-/',
  '@oxfmt/binding-[\\w-]+/-/',
  '@sentry/cli-(?:linux|darwin|win32)[\\w-]*/-/',
  '@tauri-apps/cli-(?:linux|darwin|win32)[\\w-]*/-/',
  '@zed-industries/[\\w-]+-acp-(?:linux|darwin|win32)[\\w-]*/-/',
  '@cursor/sdk-(?:linux|darwin|win32)[\\w-]*/-/',
].join('|') + ')');

function leftOut(url) {
  const file = String(url).split('/-/')[1] || '';
  return NOT_RUN.test(url) || (/linux/i.test(url) && forOtherLibc(file.replace(/\.tgz$/, '')));
}

// Cloudflare's runtime, 40 MB for each version: a worker is run by the verifier's own host, and of 1,100 apps none was
// started with it. It cannot be left out, because then its package fetches it: a package with a program that says no
// stands in for it. The lock file gets the hash of that one; see `stoodIn`.
const STOOD_IN = /^\/@cloudflare\/workerd-[\w-]+\/-\//;
function standsIn(url) { return STOOD_IN.test(url); }

// The name of the package whose document stands at this path of the registry, or null.
function documentOf(url) {
  const match = /^\/((?:@[^/%]+(?:\/|%2[fF]))?[^/@%]+)$/.exec(url);
  return match && match[1].replace(/%2[fF]/, '/');
}

// The document of a package that no verification runs: every version is for no system.
function forNobody(text) {
  const about = JSON.parse(text);
  for (const version of Object.keys(about.versions || {})) about.versions[version].os = ['none'];
  return JSON.stringify(about);
}

// The path of a package file on the registry, from the address in a lock file or its name and version.
function registryPath(resolved, name, version) {
  // The shortest way to the name first: `/@scope/name/-/` is a scoped package, not `name` below `/@scope`.
  const match = /^https?:\/\/[^/]+(?:\/[^?#]*?)??\/((?:@[^/?#]+(?:\/|%2[fF]))?[^/?#@]+)\/-\/((?:@[^/?#]+\/)?[^/?#]+\.tgz)(?:[?#]|$)/.exec(resolved || '');
  if (match) return '/' + match[1] + '/-/' + match[2];
  if (resolved || !name || !/^\d[\w.+-]*$/.test(version || '')) return null;
  return '/' + name + '/-/' + name.split('/').pop() + '-' + version + '.tgz';
}

// Every package that a lock file of npm names, with its name: in `packages`, or in the older `dependencies`.
function eachPackage(lock, older, visit) {
  const one = (name, entry) => {
    if (entry && typeof entry === 'object' && !entry.link && !entry.inBundle && !entry.bundled) visit(name, entry);
  };
  if (!older) {
    for (const key of Object.keys(lock.packages || {})) {
      const at = key.lastIndexOf('node_modules/');
      const entry = lock.packages[key];
      if (at >= 0) one((entry && entry.name) || key.slice(at + 'node_modules/'.length), entry);
    }
    return;
  }
  const walk = (dependencies) => {
    for (const name of Object.keys(dependencies || {})) {
      one(name, dependencies[name]);
      walk(dependencies[name] && dependencies[name].dependencies);
    }
  };
  walk(lock.dependencies);
}

function npmPackages(text) {
  const lock = JSON.parse(text);
  const out = [];
  eachPackage(lock, !lock.packages, (name, entry) => {
    if (!allows(entry.os, process.platform) || !allows(entry.cpu, process.arch)) return;
    if (Array.isArray(entry.libc) ? !allows(entry.libc, 'glibc') : entry.optional && forOtherLibc(name)) return;
    out.push({ url: registryPath(entry.resolved, name, entry.version), integrity: entry.integrity });
  });
  return out;
}

// Gives the packages of a lock file of npm that have none the address and the hash that `known` has for them, and
// the optional ones for the other C library its name: npm then leaves them out.
function completed(text, known) {
  const lock = JSON.parse(text);
  let count = 0;
  const complete = (name, entry) => {
    if (entry.optional && !entry.libc && forOtherLibc(name)) { entry.libc = ['musl']; count++; }
    const url = entry.integrity ? null : registryPath(entry.resolved, name, entry.version);
    if (!url || !known[url]) return;
    entry.resolved = entry.resolved || REGISTRY + url;
    entry.integrity = known[url];
    count++;
  };
  eachPackage(lock, false, complete);
  eachPackage(lock, true, complete);
  return count ? JSON.stringify(lock, null, 2) : null;
}

// The lock file of yarn 1. Later versions have their own archive format and hashes.
function yarnPackages(text) {
  if (/^__metadata:/m.test(text)) return [];
  const out = [];
  for (const block of text.split(/\n(?=\S)/)) {
    const resolved = /^ {2}resolved "([^"]+)"/m.exec(block);
    const integrity = /^ {2}integrity (.+)$/m.exec(block);
    if (!resolved) continue;
    const sha1 = /#([0-9a-f]{40})$/.exec(resolved[1]);
    const url = registryPath(resolved[1]);
    if (!url || namedForAnother(url)) continue;
    out.push({ url: url, integrity: integrity ? integrity[1] : sha1 ? 'sha1-' + Buffer.from(sha1[1], 'hex').toString('base64') : null, yarn: true });
  }
  return out;
}

// The lock file of later versions of yarn. What it says of a hash is that of its own archive, not of the package.
function berryPackages(text) {
  const out = [];
  for (const block of text.split(/\n(?=\S)/)) {
    const about = /^ {2}resolution: "?((?:@[^\s"/]+\/)?[^\s"/@]+)@npm:(\d[\w.+-]*)"?$/m.exec(block);
    const conditions = /^ {2}conditions: (.+)$/m.exec(block);
    const others = (field, own) => {
      const named = conditions ? conditions[1].split(/[&\s()]+/).filter((word) => word.indexOf(field + '=') === 0).map((word) => word.slice(field.length + 1)) : [];
      return named.length > 0 && named.indexOf(own) < 0;
    };
    if (!about || others('os', process.platform) || others('cpu', process.arch) || others('libc', 'glibc')) continue;
    out.push({ url: registryPath('', about[1], about[2]), integrity: null });
  }
  return out;
}

// The parts of programs for other platforms in a lock file of yarn 1: only what others name as optional, because a
// package that the project needs may be called `is-windows`. Gives the lock file without their hashes, and each
// one's name, version and address.
function standIns(text) {
  const needed = new Set(), optional = new Set(), found = [];
  const blocks = text.split(/\n(?=\S)/);
  for (const block of blocks) {
    let into = null;
    for (const line of block.split('\n')) {
      if (/^ {2}\S/.test(line)) into = /^ {2}optionalDependencies:/.test(line) ? optional : needed;
      const name = /^ {4}"?((?:@[^\s"/]+\/)?[^\s"/]+)"? /.exec(line);
      if (name && into) into.add(name[1]);
    }
  }
  const lock = blocks.map((block) => {
    const name = /^"?((?:@[^\s"/@]+\/)?[^\s"/@]+)@/.exec(block), version = /^ {2}version "([\w.+-]+)"/m.exec(block);
    const url = registryPath((/^ {2}resolved "([^"]+)"/m.exec(block) || [])[1]);
    if (!name || !version || !url || !optional.has(name[1]) || needed.has(name[1])) return block;
    if (!namedForAnother(name[1]) && !leftOut(url) && !standsIn(url) && !(name[1] === 'fsevents' && process.platform !== 'darwin')) return block;
    found.push({ name: name[1], version: version[1], url: url });
    return block.replace(/^( {2}resolved "[^"#]+)#[0-9a-f]+"/m, '$1"').replace(/^ {2}integrity .*\n/m, '');
  }).join('\n');
  return { lock: lock, found: found };
}

// A package file with these files: `[name, mode, text]`.
function smallPackage(files) {
  const parts = [];
  for (const [name, mode, contents] of files) {
    const text = Buffer.from(contents);
    const head = Buffer.alloc(512);
    head.write('package/' + name);
    head.write(mode + '\0' + '0000000\0' + '0000000\0' + ('00000000000' + text.length.toString(8)).slice(-11) + '\0' + '00000000000\0' + '        ' + '0', 100);
    head.write('ustar\0' + '00', 257);
    head.write(('000000' + head.reduce((sum, byte) => sum + byte, 0).toString(8)).slice(-6) + '\0 ', 148);
    parts.push(head, text, Buffer.alloc((512 - text.length % 512) % 512));
  }
  return zlib.gzipSync(Buffer.concat(parts.concat(Buffer.alloc(1024))));
}

// A package file with nothing but a manifest, for no platform; or what stands in for a program (`STOOD_IN`).
function emptyPackage(name, version) {
  if (standsIn('/' + name + '/-/')) {
    return smallPackage([
      ['package.json', '0000644', JSON.stringify({ name: name, version: version })],
      ['bin/workerd', '0000755', '#!/bin/sh\necho "workerd is not in this image" >&2\nexit 1\n'],
    ]);
  }
  return smallPackage([['package.json', '0000644', JSON.stringify({ name: name, version: version, os: ['none'], cpu: ['none'] })]]);
}

function hashOf(contents) { return 'sha512-' + crypto.createHash('sha512').update(contents).digest('base64'); }

// The text of a lock file of npm or Bun with the hashes of what stands in, and which those are.
function stoodIn(file, text) {
  const found = [];
  const note = (name, version) => {
    found.push({ name: name, version: version, url: registryPath('', name, version) });
    return hashOf(emptyPackage(name, version));
  };
  if (/\.json$/.test(file) && text.indexOf('@cloudflare/workerd-') >= 0) {
    const lock = JSON.parse(text);
    for (const older of [false, true]) {
      eachPackage(lock, older, (name, entry) => {
        if (entry.integrity && standsIn('/' + name + '/-/') && !namedForAnother(name)) entry.integrity = note(name, entry.version);
      });
    }
    if (found.length) text = JSON.stringify(lock, null, 2);
  } else if (/bun\.lock$/.test(file)) {
    const one = /(\["(@cloudflare\/workerd-[\w-]+)@([\w.+-]+)", "", \{[^\]]*\}, ")sha512-[^"]+(")/g;
    text = text.replace(one, (all, before, name, version, after) => (namedForAnother(name) ? all : before + note(name, version) + after));
  }
  return { lock: text, found: found };
}

// The same for a lock file of pnpm. With `nodeLinker: hoisted` every install after the first one (of a test, or of the
// project's own `postinstall`) fetches the parts for all platforms, 700 MB for one project. The hash in the lock file is
// that of the empty package.
function pnpmStandIns(text) {
  const blocks = text.split(/\n(?=\S| {2}\S)/), found = [];
  const named = (block) => /^ {2}["']?\/?((?:@[^/@\s]+\/)?[^/@\s]+)[@/](\d[^("'_\s:]*)["']?:/.exec(block);
  const optional = new Set();
  for (const block of blocks) if (/^ {4}optional: true$/m.test(block) && named(block)) optional.add(named(block).slice(1).join('@'));
  const lock = blocks.map((block) => {
    const about = named(block), hash = /^( {4}resolution: \{integrity: )[^},]+(\})/m;
    if (!about || !optional.has(about.slice(1).join('@')) || !hash.test(block)) return block;
    const list = (field) => ((new RegExp('^ {4}' + field + ': *\\[([^\\]]*)\\]', 'm').exec(block) || [])[1] || '').split(',').map((word) => word.replace(/["'\s]/g, '')).filter(Boolean);
    const url = registryPath('', about[1], about[2]);
    if (!standsIn(url) && allows(list('os'), process.platform) && allows(list('cpu'), process.arch) && allows(list('libc'), 'glibc')) return block;
    found.push({ name: about[1], version: about[2], url: url });
    return block.replace(hash, '$1' + hashOf(emptyPackage(about[1], about[2])) + '$2');
  }).join('\n');
  return { lock: lock, found: found };
}

// The lock file of pnpm. A package is a block named `name@1.2.3`, `/name@1.2.3(peer@1.0.0)` or, in old files,
// `/name/1.2.3_peer@1.0.0`. A file can hold two documents; the first one then names pnpm itself.
function pnpmPackages(text) {
  const out = [];
  for (const part of text.split(/^packages:[ \t]*\r?$/m).slice(1)) {
    const section = part.split(/\n(?=[^\s#])/)[0];
    for (const block of section.split(/\n(?= {2}[^\s])/)) {
      const key = /^\s*["']?\/?((?:@[^/@]+\/)?[^/@]+)[@/](\d[^("'_\s:]*)/.exec(block);
      const integrity = /\bintegrity: *["']?([^,}\s"']+)/.exec(block);
      if (!key || !integrity) continue;
      const list = (field) => {
        const found = new RegExp('^ {4}' + field + ': *\\[([^\\]]*)\\]', 'm').exec(block);
        return found ? found[1].split(',').map((word) => word.replace(/["'\s]/g, '')).filter(Boolean) : [];
      };
      if (!allows(list('os'), process.platform) || !allows(list('cpu'), process.arch) || !allows(list('libc'), 'glibc')) continue;
      const tarball = /\btarball: *["']?([^,}\s"']+)/.exec(block);
      out.push({ url: registryPath(tarball ? tarball[1] : '', key[1], key[2]), integrity: integrity[1] });
    }
  }
  return out;
}

// The lock file of Bun: JSON with commas at the end of its lists. A package from the registry is
// `["name@1.2.3", "", { "os": "linux", ... }, "sha512-..."]`; others have fewer parts.
function bunPackages(text) {
  const lock = JSON.parse(text.replace(/,(\s*[}\]])/g, '$1'));
  const out = [];
  for (const key of Object.keys(lock.packages || {})) {
    const parts = lock.packages[key];
    if (!Array.isArray(parts) || parts.length < 4 || typeof parts[0] !== 'string') continue;
    const at = parts[0].lastIndexOf('@');
    const about = parts[2] || {};
    const list = (value) => (typeof value === 'string' ? [value] : value);
    if (!allows(list(about.os), process.platform) || !allows(list(about.cpu), process.arch)) continue;
    if (parts[1] && !/^https:\/\/registry\.npmjs\.org\//.test(parts[1])) continue;
    out.push({ url: registryPath('', parts[0].slice(0, at), parts[0].slice(at + 1)), integrity: parts[3] });
  }
  return out;
}

// The packages of a `bun.lockb`, the lock file of Bun before 1.2: the whole address of each stands among its bytes, and no hash
// that can be read. `namedForAnother` tells the parts for other systems by their names.
const BUN_ADDRESS = REGISTRY + '/';
function bunBinaryPackages(bytes) {
  const urls = new Set();
  for (const found of bytes.toString('latin1').match(/https:\/\/registry\.npmjs\.org\/[\w@%.+\/-]+?\.tgz/g) || []) {
    const url = registryPath(found, '', '');
    if (url && !namedForAnother(url.split('/-/')[0].slice(1)) && !leftOut(url)) urls.add(url);
  }
  return Array.from(urls, (url) => ({ url: url, integrity: '' }));
}

// The same bytes with addresses that lead to `door`, as long as those before: the file counts its bytes.
function leadBunBinary(bytes, door) {
  const to = Buffer.from(door + '/'.repeat(BUN_ADDRESS.length - door.length));
  const out = Buffer.from(bytes);
  for (let at = out.indexOf(BUN_ADDRESS); at >= 0; at = out.indexOf(BUN_ADDRESS, at + to.length)) to.copy(out, at);
  return out;
}

// The text of a lock file in which the parts that `leftOut` names are for no system. npm, pnpm, Bun and later versions
// of yarn then leave them out, as those for other systems, and ask for none of them. Only what is optional, and what
// the file says a system of. `file` is its name.
function lighter(file, text) {
  if (/\.json$/.test(file)) {
    const lock = JSON.parse(text);
    let count = 0;
    eachPackage(lock, false, (name, entry) => {
      if (!entry.optional || !Array.isArray(entry.os) || !leftOut(registryPath(entry.resolved, name, entry.version) || '')) return;
      entry.os = ['none'];
      count++;
    });
    return count ? JSON.stringify(lock, null, 2) : text;
  }
  if (/bun\.lock$/.test(file)) {
    const lock = JSON.parse(text.replace(/,(\s*[}\]])/g, '$1'));
    const entries = Object.keys(lock.packages || {}).map((key) => (lock.packages[key] || [])[2]);
    const holders = entries.concat(Object.keys(lock.workspaces || {}).map((key) => lock.workspaces[key]));
    const needed = new Set();
    for (const holder of holders) for (const name of Object.keys((holder && holder.dependencies) || {})) needed.add(name);
    // The first name is the one that others know it by: `@openai/codex-linux-arm64` is a version of `@openai/codex`.
    const one = /^(\s*"(?:[^"\n]*?\/)??((?:@[^"@/\n]+\/)?[^"@/\n]+)": \["((?:@[^"@/\n]+\/)?[^"@/\n]+)@([^"\n]+)", "[^"\n]*", \{[^\n]*?"os": )(?:"[^"\n]*"|\[[^\]\n]*\])/gm;
    return text.replace(one, (all, before, known, name, version) => (needed.has(known) || !leftOut(registryPath('', name, version) || '') ? all : before + '"none"'));
  }
  if (/yarn\.lock$/.test(file)) {
    return text.split(/\n(?=\S)/).map((block) => {
      const about = /^ {2}resolution: "?((?:@[^\s"/]+\/)?[^\s"/@]+)@npm:(\d[\w.+-]*)"?$/m.exec(block);
      if (!about || !leftOut(registryPath('', about[1], about[2]) || '')) return block;
      return block.replace(/^( {2}conditions: (?:.*\bos=| *os=))[\w-]+/m, '$1none');
    }).join('\n');
  }
  const blocks = text.split(/\n(?=\S| {2}\S)/);
  const named = (block) => /^ {2}["']?\/?((?:@[^/@\s]+\/)?[^/@\s]+)[@/](\d[^("'_\s:]*)/.exec(block);
  const optional = new Set();
  for (const block of blocks) if (/^ {4}optional: true$/m.test(block) && named(block)) optional.add(named(block).slice(1).join('@'));
  return blocks.map((block) => {
    const about = named(block);
    if (!about || !optional.has(about.slice(1).join('@')) || !leftOut(registryPath('', about[1], about[2]) || '')) return block;
    return block.replace(/^( {4}os: *)\[[^\]\n]*\]/m, '$1[none]');
  }).join('\n');
}

// Whether a folder is one of the workspace of `root`, by the patterns in its manifest or in pnpm's own file.
function belongs(root, folder) {
  let patterns = [];
  try {
    const named = JSON.parse(read(path.join(root, 'package.json')) || '{}').workspaces;
    patterns = Array.isArray(named) ? named : (named && named.packages) || [];
  } catch (e) { /* no manifest that can be read names none */ }
  const listed = /^packages:[ \t]*\r?\n((?:[ \t]*(?:-.*|#.*)?\r?\n?)*)/m.exec(read(path.join(root, 'pnpm-workspace.yaml')) || '');
  if (listed) patterns = patterns.concat(listed[1].split('\n').map((line) => line.replace(/^[ \t]*-[ \t]*|["'\r]|[ \t]+#.*$/g, '').trim()));
  const name = path.relative(root, folder).split(path.sep).join('/');
  return patterns.some((pattern) => {
    const text = String(pattern).replace(/^\.\//, '').replace(/\/+$/, '');
    if (!text || text[0] === '!' || text.length > 200) return false;
    const parts = text.replace(/[.+^$()|[\]\\?]/g, '\\$&').replace(/\*\*\/?/g, '\0').replace(/\*/g, '[^/]*').replace(/\0/g, '(?:.*)?');
    try { return new RegExp('^' + parts.replace(/\{([^{}]*)\}/g, (all, words) => '(?:' + words.split(',').join('|') + ')') + '$').test(name); } catch (e) { return false; }
  });
}

// The folder whose lock file a package manager reads that is started here: this one, or the root of its workspace.
function lockFolder(names) {
  const here = process.cwd();
  const has = (folder) => names.some((name) => fs.existsSync(path.join(folder, name)));
  if (has(here)) return here;
  for (let folder = path.dirname(here); folder !== path.dirname(folder); folder = path.dirname(folder)) {
    if (belongs(folder, here)) return has(folder) ? folder : null;
  }
  return null;
}

function copyLocks(target, names) {
  const locks = names.filter((name) => name !== 'package.json');
  const folder = lockFolder(locks);
  if (!folder) { process.exitCode = 1; return; }
  makeDir(target);
  for (const name of names) {
    const text = read(path.join(folder, name));
    if (text !== null) fs.writeFileSync(path.join(target, name), text);
  }
}

const DEPENDENCIES = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];

// Whether all that a manifest wants is a version, a range or a tag of the registry, also under another name.
function plain(wanted) {
  return Object.keys(wanted).every((name) => {
    const spec = wanted[name];
    if (spec && typeof spec === 'object') return plain(spec);
    return /^(?:@[\w~][\w.~-]*\/)?[\w~][\w.~-]*(?:@[\w.^~<>=|*+ -]*)?$|^\.$/.test(name) && typeof spec === 'string' && spec.length < 200 &&
      /^(?:npm:(?:@[\w.~-]+\/)?[\w.~-]+@)?[\w.^~<>=|*+ -]*$/.test(spec);
  });
}

function writeNeed(target) {
  let manifest = null;
  try { manifest = JSON.parse(read('package.json')); } catch (e) { /* nothing to make a lock file from */ }
  const need = { name: 'app', version: '0.0.0' };
  process.exitCode = 1;
  if (!manifest || manifest.workspaces) return;
  for (const field of DEPENDENCIES.concat('overrides')) {
    if (!manifest[field]) continue;
    if (typeof manifest[field] !== 'object' || Array.isArray(manifest[field]) || !plain(manifest[field])) return;
    need[field] = manifest[field];
  }
  if (!DEPENDENCIES.some((field) => need[field])) return;
  makeDir(target);
  fs.writeFileSync(path.join(target, 'need.json'), JSON.stringify(need));
  process.exitCode = 0;
}

// The lock file for `need.json`, beside it and in `folder/made`. npm asks the store for the registry's documents first.
// What some packages want of others may not fit together: the install then goes on without it, and so does this.
function makeLock(store, folder) {
  const need = read('need.json');
  if (need === null) return;
  const made = path.join(folder, 'made');
  makeDir(made);
  fs.writeFileSync(path.join(made, 'package.json'), need);
  const refused = [];
  let lock = null;
  for (const option of ['--no-legacy-peer-deps', '--legacy-peer-deps']) {
    const ended = childProcess.spawnSync(process.platform === 'win32' ? 'npm.cmd' : 'npm', ['install', '--package-lock-only', '--ignore-scripts',
      '--no-audit', '--no-fund', '--prefer-offline', option, '--cache', path.join(path.resolve(store), 'documents')],
    { cwd: made, stdio: ['ignore', 'ignore', 'pipe'], encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 10 * 60 * 1000 });
    lock = read(path.join(made, 'package-lock.json'));
    if (lock) break;
    refused.push((/\bcode ([A-Z][A-Z0-9_]{2,40})/.exec(ended.stderr || '') || [])[1] || (ended.error ? 'TIME' : 'UNKNOWN'));
    if (refused[0] !== 'ERESOLVE') break;
  }
  console.log('jss-store: ' + JSON.stringify(Object.assign({ made: lock ? 1 : 0 }, refused.length ? { refused: refused } : {})));
  if (lock) fs.writeFileSync('package-lock.json', lock);
}

// What the lock file for this folder names; `only`: the one of this name, whatever others lie beside it. `known`: the
// hashes of those that it names without one. Those that nobody knows yet have no `hash`.
function packages(only, known) {
  let found = [];
  const readers = [['yarn.lock', yarnPackages], ['npm-shrinkwrap.json', npmPackages], ['package-lock.json', npmPackages],
    ['pnpm-lock.yaml', pnpmPackages], ['bun.lock', bunPackages]].filter((one) => !only || one[0] === only);
  const folder = lockFolder(readers.map((one) => one[0])) || '.';
  const reader = readers.find((one) => read(path.join(folder, one[0])));
  const npm = !!reader && reader[1] === npmPackages;
  try {
    found = reader ? reader[1](read(path.join(folder, reader[0]))) : [];
  } catch (e) { console.error('jss-store: ' + e.message); }
  const seen = new Set();
  return found.filter((item) => {
    item.hash = strongest(item.integrity) || strongest((known || {})[item.url]);
    // A hash that cannot be read is no missing one: npm decides what to make of it.
    if (!item.url || (!item.hash && (!npm || item.integrity))) return false;
    const key = item.url + (item.hash ? item.hash.hex : '');
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// The contents of a stored package, or null when it is not there or not what its name says.
function stored(store, hash) {
  let contents;
  try { contents = fs.readFileSync(contentPath(store, hash)); } catch (e) { return null; }
  return crypto.createHash(hash.algorithm).update(contents).digest('hex') === hash.hex ? contents : null;
}

function download(url, hash, agent) {
  return new Promise((resolve, reject) => {
    const request = https.get(REGISTRY + url, { agent: agent, headers: { 'user-agent': 'npm' } }, (response) => {
      if (response.statusCode !== 200) { response.resume(); reject(new Error('status ' + response.statusCode)); return; }
      const parts = [];
      let size = 0;
      response.on('data', (part) => {
        size += part.length;
        if (size > MAX_FILE) request.destroy(new Error('too large')); else parts.push(part);
      });
      response.on('error', reject);
      response.on('end', () => {
        const contents = Buffer.concat(parts);
        const got = hash && crypto.createHash(hash.algorithm).update(contents).digest('hex');
        if (!hash || got === hash.hex) resolve(contents); else reject(new Error('other contents than the lock file says'));
      });
    });
    request.setTimeout(IDLE_MS, () => request.destroy(new Error('no answer')));
    request.on('error', reject);
  });
}

// The note with the hash of a package that was asked for by its address alone.
function notePath(store, url) {
  const name = crypto.createHash('sha256').update(url).digest('hex');
  return path.join(store, 'known', name.slice(0, 2), name.slice(2));
}

// A file appears under its name only when it is complete: other builds read here meanwhile.
function put(store, hash, contents) { putFile(store, contentPath(store, hash), contents); }

function putFile(store, file, contents) {
  const part = path.join(store, 'tmp', 'jss-' + process.pid + '-' + crypto.randomBytes(8).toString('hex'));
  makeDir(path.join(store, 'tmp'));
  fs.writeFileSync(part, contents, { mode: 0o644 });
  makeDir(path.dirname(file));
  fs.renameSync(part, file);
}

// A program that a build installs by its name, as `bun@latest`: its package, and those of its parts that are for
// this computer. No lock file of the project names them; the registry says which hash each has.
function program(name, version, agent, ask) {
  return ask('/' + name.replace('/', '%2f') + '/' + version, agent).then((text) => {
    const about = JSON.parse(text);
    const item = { url: registryPath(about.dist.tarball), hash: strongest(about.dist.integrity) };
    const parts = about.optionalDependencies || {};
    const ours = Object.keys(parts).filter((part) => !namedForAnother(part)).slice(0, 8);
    return Promise.all(ours.map((part) => program(part, parts[part], agent, ask)))
      .then((found) => [].concat.apply(item.url && item.hash ? [item] : [], found));
  }).catch(() => []);
}

// The programs of this project: pnpm in the version that its manifest names, which corepack downloads for each
// project of pnpm, and the one that the build asks for.
function programs(asked, agent, ask) {
  const wanted = [];
  if (read('pnpm-lock.yaml') !== null) {
    let version = 'latest';
    try {
      const named = /^pnpm@(\d[\w.-]*)/.exec(String(JSON.parse(read('package.json') || '{}').packageManager));
      if (named) version = named[1];
    } catch (e) { /* corepack takes the newest one too */ }
    wanted.push(['pnpm', version]);
  }
  const named = /^([a-z]+)@(.+)$/.exec(asked || '');
  // npm takes the newest version for a range that it fits, and that is nearly always so.
  if (named) wanted.push([named[1], /^\d[\w.-]*$/.test(named[2]) ? named[2] : 'latest']);
  return Promise.all(wanted.map((one) => program(one[0], one[1], agent, ask))).then((found) => [].concat.apply([], found));
}

function answer(url, agent) {
  return new Promise((resolve, reject) => {
    const request = https.get(REGISTRY + url, { agent: agent, headers: { 'user-agent': 'npm' } }, (response) => {
      const parts = [];
      response.on('data', (part) => { parts.push(part); if (parts.length > 5000) request.destroy(new Error('too large')); });
      response.on('error', reject);
      response.on('end', () => (response.statusCode === 200 ? resolve(Buffer.concat(parts).toString('utf8')) : reject(new Error('status'))));
    });
    request.setTimeout(IDLE_MS, () => request.destroy(new Error('no answer')));
    request.on('error', reject);
  });
}

function fetchAll(store, folder, asked, get, ask, kept) {
  const started = Date.now();
  makeLock(store, folder);
  const agent = new https.Agent({ keepAlive: true, maxSockets: PARALLEL });
  const wanted = packages();
  const known = {};
  const count = { there: 0, fetched: 0, bytes: 0, left: 0, unkept: 0, unnamed: 0 };
  const from = get || download;
  let next = 0;
  let named = 0;
  const work = () => {
    if (next >= wanted.length) return Promise.resolve();
    const program = next < named;
    const item = wanted[next++];
    const unnamed = !item.hash;
    if (unnamed) { count.unnamed++; item.hash = strongest(read(notePath(store, item.url))); }
    const note = () => { if (unnamed) known[item.url] = item.hash.algorithm + '-' + Buffer.from(item.hash.hex, 'hex').toString('base64'); };
    const there = item.hash && stored(store, item.hash);
    if (there) { count.there++; note(); put(folder, item.hash, there); return Promise.resolve().then(work); }
    if ((kept && !program) || Date.now() - started > TOTAL_MS || count.bytes > MAX_TOTAL) { count.left++; return Promise.resolve().then(work); }
    return from(item.url, item.hash, agent).catch(() => from(item.url, item.hash, agent)).then((contents) => {
      if (!item.hash) item.hash = { algorithm: 'sha512', hex: crypto.createHash('sha512').update(contents).digest('hex') };
      note();
      put(folder, item.hash, contents);
      count.fetched++; count.bytes += contents.length;
      // A store that cannot be written costs the next project a download, not this one a second.
      try {
        put(store, item.hash, contents);
        if (unnamed) putFile(store, notePath(store, item.url), known[item.url]);
      } catch (e) { count.unkept++; }
    }).catch(() => { count.left++; }).then(work);
  };
  return programs(asked, agent, ask || answer).then((more) => {
    // No lock file names them: `use` and `serve` read them here.
    if (more.length) {
      makeDir(folder);
      fs.writeFileSync(path.join(folder, 'more.json'), JSON.stringify(more));
      wanted.unshift.apply(wanted, more);
      named = more.length;
    }
    return Promise.all(Array.from({ length: PARALLEL }, work));
  }).then(() => {
    agent.destroy();
    if (Object.keys(known).length) { makeDir(folder); fs.writeFileSync(path.join(folder, 'known.json'), JSON.stringify(known)); }
    console.log('jss-store: ' + JSON.stringify(count));
  });
}

// What `fetch` found beside the lock file: programs, and the hashes that the lock file lacks.
function found(folder, name, none) {
  try { return JSON.parse(read(path.join(folder, name))) || none; } catch (e) { return none; }
}

function more(folder) { return found(folder, 'more.json', []); }

// Writes what the lock file for this folder lacks into it, so that npm asks for no package's versions.
function completeLock(known) {
  const names = ['npm-shrinkwrap.json', 'package-lock.json'];
  const folder = lockFolder(names);
  const file = folder && names.map((name) => path.join(folder, name)).find((name) => read(name) !== null);
  try {
    const text = file && completed(read(file), known);
    if (text) fs.writeFileSync(file, text);
  } catch (e) { console.error('jss-store: ' + e.message); }
}

// Gives yarn 1 an empty package for each part of a program that is for another platform. How many.
function withoutOthers() {
  const folder = lockFolder(['yarn.lock']);
  const text = folder && read(path.join(folder, 'yarn.lock'));
  if (!text || /^__metadata:/m.test(text)) return 0;
  const others = standIns(text);
  if (!others.found.length) return 0;
  makeDir(YARN_MIRROR);
  for (const one of others.found) fs.writeFileSync(mirrorName(one.url), emptyPackage(one.name, one.version));
  fs.writeFileSync(path.join(folder, 'yarn.lock'), others.lock);
  return others.found.length;
}

// yarn looks for `@scope-name-1.0.0.tgz` in one folder.
function mirrorName(url) {
  const scope = /^\/(@[^/%]+)(?:\/|%2[fF])/.exec(url);
  return path.join(YARN_MIRROR, (scope ? scope[1] + '-' : '') + url.split('/').pop());
}

function useAll(store, only) {
  const cache = process.env.npm_config_cache || path.join(os.homedir(), '.npm');
  const count = { used: 0, missing: 0 };
  const known = only ? {} : found(store, 'known.json', {});
  const made = only ? null : read(path.join(store, 'made', 'package-lock.json'));
  if (made && !lockFolder(['package-lock.json', 'npm-shrinkwrap.json'])) fs.writeFileSync('package-lock.json', made);
  completeLock(known);
  for (const item of only ? more(store) : packages('', known)) {
    const contents = item.hash && stored(store, item.hash);
    if (!contents) { count.missing++; continue; }
    // npm looks for the hash in its cache.
    const file = item.yarn ? mirrorName(item.url) : contentPath(cache, item.hash);
    makeDir(path.dirname(file));
    fs.writeFileSync(file, contents);
    count.used++;
  }
  // Last: it changes the lock file, which names what was copied.
  const others = only ? 0 : withoutOthers();
  console.log('jss-store: ' + JSON.stringify(Object.assign(count, others ? { others: others } : {})));
}

function serveAll(folder, file, registry) {
  const names = new Map();
  for (const item of packages('pnpm-lock.yaml').concat(packages('bun.lock'))) names.set(item.url, item.hash);
  for (const item of more(folder)) names.set(item.url, item.hash);
  const count = { used: 0, passed: 0 };
  const server = http.createServer((request, response) => {
    const hash = names.get(request.url.replace(/%2f/gi, '/').replace(/^\/+/, '/'));
    const contents = hash && request.method === 'GET' ? stored(folder, hash) : null;
    if (contents) {
      count.used++;
      response.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': contents.length });
      response.end(contents);
      return;
    }
    count.passed++;
    const headers = Object.assign({}, request.headers);
    delete headers.host;
    delete headers.connection;
    const from = registry || REGISTRY;
    const asked = (from.startsWith('https:') ? https : http).request(from + request.url, { method: request.method, headers: headers }, (answer) => {
      response.writeHead(answer.statusCode, answer.headers);
      answer.pipe(response);
    });
    asked.on('error', () => { if (!response.headersSent) response.writeHead(502); response.end(); });
    request.pipe(asked);
  });
  process.on('SIGTERM', () => { console.log('jss-store: ' + JSON.stringify(count)); process.exit(0); });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      fs.writeFileSync(file + '.part', 'http://127.0.0.1:' + server.address().port + '/');
      fs.renameSync(file + '.part', file);
      resolve(server);
    });
  });
}

// -- the door to the stock -----------------------------------------------------------------------

// Another program of this computer (`JSS_VERIFY_STOCK`) keeps what builds fetched before: packages and documents of the
// registry, engines of Prisma, packages of Debian. A step reaches it without a network, by the socket that BuildKit
// forwards for an ssh-agent. Only that protocol gets through: a question is something to sign (13), the answer a
// signature (14). `with` runs a command beside a server on 127.0.0.1 that turns requests into such questions. What the
// stock does not give is fetched directly, as without it.
const DOOR_PORT = 4873;
const DOOR = 'http://127.0.0.1:' + DOOR_PORT + '/';
const LINES = 16;
const APT_SETTINGS = '/etc/apt/apt.conf.d/99jss-door';
// Other names of the npm registry in lock files. Two of them do not answer any more.
const MIRRORS = /https?:\/\/registry\.(?:yarnpkg\.com|npmmirror\.com|npm\.taobao\.org|nlark\.com)\//g;
// All its names in the settings of a project, often without the last slash.
const NAMED = /https?:\/\/registry\.(?:npmjs\.org|yarnpkg\.com|npmmirror\.com|npm\.taobao\.org|nlark\.com)(?![\w.:-])/g;

const SETTINGS = {
  npm_config_registry: DOOR,
  pnpm_config_registry: DOOR,
  BUN_CONFIG_REGISTRY: DOOR,
  COREPACK_NPM_REGISTRY: DOOR.slice(0, -1),
  YARN_NPM_REGISTRY_SERVER: DOOR.slice(0, -1),
  YARN_UNSAFE_HTTP_WHITELIST: '127.0.0.1',
  PRISMA_ENGINES_MIRROR: DOOR + '_/binaries.prisma.sh',
  npm_config_disturl: DOOR + '_/nodejs.org/dist',
  // From version 12 on pnpm asks for the document of every package in the lock file, to see how old each version is.
  pnpm_config_minimum_release_age: '0',
  // Over a slow line the first byte of a file can take minutes. npm, pnpm, and yarn from 2 on, which refuses to start
  // when the environment names a setting that it does not know: yarn 1 has its own in the image's ~/.yarnrc.
  npm_config_fetch_timeout: '1200000',
  pnpm_config_fetch_timeout: '1200000',
  YARN_HTTP_TIMEOUT: '1200000',
};

// Writes a file for the time of a command. Gives what takes it away again; one that is there already stays as it is.
function lend(file, contents) {
  try { fs.writeFileSync(file, contents, { flag: 'wx' }); } catch (e) { return () => {}; }
  return () => { try { fs.unlinkSync(file); } catch (e) { /* somebody else did */ } };
}

function sshString(contents) {
  const size = Buffer.alloc(4);
  size.writeUInt32BE(contents.length);
  return Buffer.concat([size, contents]);
}

// Puts one question on a connection, and gives what the stock says of the file and some of it.
function exchange(line, question) {
  return new Promise((resolve, reject) => {
    const parts = [];
    let size = 0;
    let wanted = -1;
    const over = (error, message) => {
      line.removeAllListeners();
      if (error) { line.on('error', () => {}); line.destroy(); reject(error); return; }
      try {
        if (message[0] !== 14) throw new Error('no answer');
        const at = 9 + message.readUInt32BE(5);
        const body = message.subarray(at + 4, at + 4 + message.readUInt32BE(at));
        const end = body.indexOf(10);
        resolve({ line: line, told: JSON.parse(body.subarray(0, end).toString('utf8')), contents: body.subarray(end + 1) });
      } catch (e) { line.destroy(); reject(e); }
    };
    line.on('error', over);
    line.on('close', () => over(new Error('closed')));
    line.on('data', (part) => {
      parts.push(part);
      size += part.length;
      if (wanted < 0 && size >= 4) wanted = Buffer.concat(parts).readUInt32BE(0);
      if (wanted >= 0 && size >= wanted + 4) over(null, Buffer.concat(parts).subarray(4));
    });
    // The key to sign with, of a kind that nobody has, the question, and no flags.
    const signed = [Buffer.from([13]), sshString(sshString(Buffer.from('jss'))), sshString(Buffer.from(JSON.stringify(question))), Buffer.alloc(4)];
    line.write(sshString(Buffer.concat(signed)));
  });
}

// Asks the stock at `socket`, over a few connections that stay open.
function asker(socket) {
  const idle = [];
  const queue = [];
  let free = LINES;
  const enter = () => (free > 0 ? (free--, Promise.resolve()) : new Promise((resolve) => queue.push(resolve)));
  const leave = () => { const next = queue.shift(); if (next) next(); else free++; };
  const once = (question) => exchange(idle.pop() || net.connect(socket), question);
  return (question) => enter().then(() => once(question).catch(() => once(question))).then(
    (answer) => { idle.push(answer.line); leave(); return answer; },
    (error) => { leave(); throw error; });
}

// What a request at the door is for. A package manager asks it as a registry, apt as a proxy.
function addressOf(url) {
  if (/^https?:\/\//.test(url)) return url;
  url = url.replace(/^\/{2,}/, '/');                  // see `leadBunBinary`
  const other = /^\/_\/([a-z0-9.-]+)(\/.*)$/.exec(url);
  return other ? 'https://' + other[1] + other[2] : REGISTRY + url;
}

function directly(url, request, response) {
  const headers = Object.assign({}, request.headers);
  for (const own of ['host', 'connection', 'proxy-connection']) delete headers[own];
  const asked = (/^https:/.test(url) ? https : http).request(url, { method: request.method, headers: headers }, (answer) => {
    response.writeHead(answer.statusCode, answer.headers);
    answer.pipe(response);
  });
  asked.on('error', () => { if (!response.headersSent) response.writeHead(502); response.end(); });
  request.pipe(asked);
}

// The server at the door. `empty` has the addresses of parts of programs for other platforms, each with its name and version.
function door(ask, empty, count) {
  const server = http.createServer((request, response) => {
    const url = addressOf(request.url);
    const part = empty.get(url);
    if (part) { response.end(emptyPackage(part.name, part.version)); return; }
    const old = () => { count.direct++; directly(url, request, response); };
    if (request.method !== 'GET' && request.method !== 'HEAD') { old(); return; }
    // npm asks for whole documents, ten times as large as the short form, since that one lacks `libc`. What is for the
    // other C library is told by its name here.
    const name = url.indexOf(REGISTRY + '/') === 0 ? documentOf(url.slice(REGISTRY.length)) : null;
    const accept = name && /^npm\//.test(request.headers['user-agent'] || '')
      ? 'application/vnd.npm.install-v1+json' : String(request.headers.accept || '');
    const nobody = !!name && request.method === 'GET' && leftOut('/' + name + '/-/' + name.split('/').pop() + '.tgz');
    const parts = [];
    let from = 0;
    let first = null;
    let left = false;
    let go = () => {};
    response.on('close', () => { left = true; go(); });
    response.on('drain', () => go());
    const next = () => ask({ url: url, accept: accept, from: from }).then((answer) => {
      const told = answer.told;
      if (left) return null;
      if (told.status === 0) return next();
      if (told.status !== 200 || (first && first.of !== told.of)) {
        if (first) response.destroy();
        else if (told.status === 404) { response.writeHead(404, { 'content-type': 'application/json' }); response.end('{"error":"Not found"}'); } else old();
        return null;
      }
      if (!first) {
        first = told;
        count.given++;
        response.writeHead(200, Object.assign({ 'content-type': told.type }, told.total === null || nobody ? {} : { 'content-length': told.total }));
        if (request.method === 'HEAD') { response.end(); return null; }
      }
      from += answer.contents.length;
      count.bytes += answer.contents.length;
      if (nobody) {
        parts.push(answer.contents);
        if (told.end) response.end(forNobody(Buffer.concat(parts).toString('utf8')));
        return told.end ? null : next();
      }
      const more = !answer.contents.length || response.write(answer.contents);
      if (told.end) { response.end(); return null; }
      return more ? next() : new Promise((resolve) => { go = resolve; }).then(next);
    });
    next().catch(() => { if (first) response.destroy(); else old(); });
  });
  // Large files over a slow line: nobody is hurried here.
  server.requestTimeout = 0;
  server.headersTimeout = 0;
  server.keepAliveTimeout = 60000;
  return server;
}

// The files below `root`, the project, whose name fits: at most 60, and none of an installed package.
function filesNamed(root, names) {
  const files = [];
  const walk = (folder, depth) => {
    let entries = [];
    try { entries = fs.readdirSync(folder, { withFileTypes: true }); } catch (e) { return; }
    for (const entry of entries) {
      const file = path.join(folder, entry.name);
      if (entry.isDirectory()) { if (depth < 4 && entry.name !== 'node_modules' && entry.name[0] !== '.') walk(file, depth + 1); continue; }
      if (entry.isFile() && names.test(entry.name) && files.length < 60) files.push(file);
    }
  };
  if (root) walk(root, 0);
  return files;
}

// Leads the settings of a project that name the registry to the door. For pnpm those of the workspace, and for all managers those of a
// scope, count more than the environment: every package came straight from the registry. Gives what puts the files back; one that the
// command changed keeps its change, with the address of the registry.
function leadSettings(root) {
  const led = [];
  for (const file of filesNamed(root, /^(?:\.npmrc|\.yarnrc|\.yarnrc\.yml|bunfig\.toml|pnpm-workspace\.yaml)$/)) {
    try {
      const before = read(file) || '';
      const text = before.replace(NAMED, DOOR.slice(0, -1));
      if (text === before) continue;
      fs.writeFileSync(file, text);
      led.push({ file: file, before: before, text: text });
    } catch (e) { console.error('jss-store: ' + e.message); }
  }
  return () => {
    for (const one of led) {
      const now = read(one.file);
      if (now === null) continue;
      const back = now === one.text ? one.before : now.split(DOOR.slice(0, -1)).join(REGISTRY);
      try { if (back !== now) fs.writeFileSync(one.file, back); } catch (e) { console.error('jss-store: ' + e.message); }
    }
  };
}

// Leads the lock files below `root`, the project, to the door, and leaves out what is for other platforms. Gives the addresses of the
// parts that yarn 1 and pnpm get an empty package for.
function leadLocks(root) {
  const empty = new Map();
  for (const file of filesNamed(root, /^(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/)) {
    try {
      const before = read(file) || '';
      let text = lighter(file, before);
      const programs = stoodIn(file, text);
      for (const one of programs.found) empty.set(REGISTRY + one.url, one);
      text = programs.lock;
      if (/\.json$/.test(file)) {
        text = (completed(text, {}) || text).replace(MIRRORS, REGISTRY + '/');
      } else if (/yarn\.lock$/.test(file) && !/^__metadata:/m.test(text)) {
        const others = standIns(text);
        for (const one of others.found) empty.set(REGISTRY + one.url, one);
        // yarn 1 asks at the address of the lock file, whatever its registry is.
        text = others.lock.replace(MIRRORS, REGISTRY + '/').split(REGISTRY + '/').join(DOOR);
      } else if (/pnpm-lock\.yaml$/.test(file)) {
        const others = pnpmStandIns(text);
        for (const one of others.found) empty.set(REGISTRY + one.url, one);
        text = others.lock.replace(MIRRORS, REGISTRY + '/');
      } else {
        text = text.replace(MIRRORS, REGISTRY + '/');
      }
      if (text !== before) fs.writeFileSync(file, text);
    } catch (e) { console.error('jss-store: ' + e.message); }
  }
  for (const file of filesNamed(root, /^bun\.lockb$/)) {
    try { fs.writeFileSync(file, leadBunBinary(fs.readFileSync(file), DOOR)); } catch (e) { console.error('jss-store: ' + e.message); }
  }
  return empty;
}

// pnpm notes where the packages came from, and installs them all again when that is another place.
function forgetDoor(root) {
  const walk = (folder, depth) => {
    let entries = [];
    try { entries = fs.readdirSync(folder, { withFileTypes: true }); } catch (e) { return; }
    for (const entry of entries) {
      const file = path.join(folder, entry.name);
      if (entry.isDirectory() && entry.name === 'node_modules') {
        const noted = path.join(file, '.modules.yaml');
        const text = read(noted);
        try { if (text && text.indexOf(DOOR) >= 0) fs.writeFileSync(noted, text.split(DOOR).join(REGISTRY + '/')); } catch (e) { /* it installs them again */ }
      } else if (entry.isDirectory() && depth < 3 && entry.name[0] !== '.') walk(file, depth + 1);
    }
  };
  if (root) walk(root, 0);
}

function withDoor(command, root) {
  const count = { given: 0, bytes: 0, direct: 0 };
  const run = (settings, over) => {
    const child = childProcess.spawn(command[0], command.slice(1), { stdio: 'inherit', env: Object.assign({}, process.env, settings) });
    const end = (code) => { over(); process.exit(code); };
    child.on('error', (e) => { console.error('jss-store: ' + e.message); end(127); });
    child.on('exit', (code) => end(code === null ? 1 : code));
  };
  const without = (e) => { console.error('jss-store: no stock: ' + e.message); run({}, () => {}); };
  const socket = process.env.SSH_AUTH_SOCK;
  if (!socket) { without(new Error('no socket')); return; }
  const ask = asker(socket);
  ask({ url: 'status' }).then((answer) => {
    if (answer.told.status !== 200) throw new Error('status ' + answer.told.status);
    const server = door(ask, leadLocks(root), count);
    server.once('error', without);
    server.listen(DOOR_PORT, '127.0.0.1', () => {
      server.removeListener('error', without);
      server.on('error', () => {});
      const hosts = ['deb.debian.org', 'security.debian.org', 'archive.debian.org'];
      const lent = lend(APT_SETTINGS, hosts.map((host) => 'Acquire::http::Proxy::' + host + ' "' + DOOR + '";\n').join(''));
      const back = leadSettings(root);
      run(SETTINGS, () => {
        lent();
        back();
        forgetDoor(root);
        console.log('jss-store: ' + JSON.stringify(count));
      });
    });
  }).catch(without);
}

module.exports = {
  npmPackages: npmPackages, yarnPackages: yarnPackages, berryPackages: berryPackages, pnpmPackages: pnpmPackages,
  bunPackages: bunPackages, bunBinaryPackages: bunBinaryPackages, leadBunBinary: leadBunBinary, fetchAll: fetchAll,
  serveAll: serveAll,
  completed: completed, leftOut: leftOut, standsIn: standsIn, stoodIn: stoodIn, lighter: lighter, documentOf: documentOf, forNobody: forNobody,
  standIns: standIns, pnpmStandIns: pnpmStandIns, emptyPackage: emptyPackage,
  leadLocks: leadLocks, leadSettings: leadSettings, forgetDoor: forgetDoor, withDoor: withDoor,
};
if (require.main === module) {
  const where = process.argv[3];
  const run = {
    lock: () => copyLocks(where, process.argv.slice(4)),
    need: () => writeNeed(where),
    fetch: () => {
      const more = process.argv.slice(5);
      return fetchAll(where, process.argv[4], more.filter((word) => word !== '--kept')[0], null, null, more.indexOf('--kept') >= 0);
    },
    use: () => useAll(where, process.argv[4]),
    serve: () => serveAll(where, process.argv[4]),
    with: () => withDoor(process.argv.slice(3), fs.existsSync('/app') ? '/app' : null),
  };
  Promise.resolve().then(run[process.argv[2]])
    .catch((e) => { console.error('jss-store: ' + (e && e.message)); });
}
