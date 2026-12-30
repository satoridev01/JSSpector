// Fills the volume at /jss-browser, once for all apps: the headless Chromium of the image that this runs in, and
// everything that it loads, down to the C library. So it runs in any image of Node, whatever its system is.
// `complete` is written last. Whoever comes in between waits for the lock (`flock`) and then finds it.
'use strict';
const childProcess = require('child_process');
const fs = require('fs');
const path = require('path');

const OUT = '/jss-browser';
const LIBRARIES = OUT + '/lib';
const BROWSERS = '/ms-playwright';
const FONTS = '/usr/share/fonts/truetype/liberation';

if (fs.existsSync(OUT + '/complete')) process.exit(0);
const shell = fs.readdirSync(BROWSERS).find((name) => name.startsWith('chromium_headless_shell-'));
const from = path.join(BROWSERS, shell, 'chrome-linux');
fs.mkdirSync(LIBRARIES, { recursive: true });
fs.cpSync(from, OUT, { recursive: true });

const run = (program, args) => childProcess.execFileSync(program, args, { encoding: 'utf8' }).split('\n').filter(Boolean);
const copied = new Set();
function withLibraries(file) {
  for (const line of run('ldd', [file])) {
    const library = /(\/\S+)\s+\(0x/.exec(line);
    if (!library || copied.has(library[1])) continue;
    copied.add(library[1]);
    fs.copyFileSync(library[1], path.join(LIBRARIES, path.basename(library[1])));
  }
}
withLibraries(from + '/headless_shell');
// The library for certificates loads these by itself.
const loaded = ['libsoftokn3.so', 'libfreebl3.so', 'libfreeblpriv3.so', 'libnssckbi.so'];
for (const file of run('find', ['/usr/lib', '-name', loaded[0], ...loaded.slice(1).flatMap((name) => ['-o', '-name', name])])) {
  withLibraries(file);
  fs.copyFileSync(file, path.join(LIBRARIES, path.basename(file)));
}

// The program names its loader in its first bytes. Ours is in the volume, under a shorter name.
const program = fs.openSync(OUT + '/headless_shell', 'r+');
const head = Buffer.alloc(4096);
fs.readSync(program, head, 0, head.length, 0);
const loader = /\/lib(?:64)?\/ld-linux[\w.-]+/.exec(head.toString('latin1'));
const ours = Buffer.alloc(loader[0].length);
ours.write(OUT + '/ld.so', 'latin1');
fs.writeSync(program, ours, 0, ours.length, loader.index);
fs.closeSync(program);
fs.copyFileSync(path.join(LIBRARIES, path.basename(loader[0])), OUT + '/ld.so');
fs.chmodSync(OUT + '/ld.so', 0o755);

fs.cpSync(FONTS, OUT + '/fonts', { recursive: true });
fs.writeFileSync(OUT + '/fonts.conf', `<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig><dir>${OUT}/fonts</dir><dir>/usr/share/fonts</dir><cachedir>/tmp/jss-fonts</cachedir></fontconfig>
`);
// The app runs without the privileges that Chromium makes its sandbox with, and with a small /dev/shm. One
// process for all, which some apps ask for, is not stable. The key is the one of the verifier's marker, which
// the app's own requests trust as well.
fs.writeFileSync(OUT + '/chrome', `#!/bin/sh
for given do
  shift
  case "$given" in
    --single-process | --no-zygote | --headless=*) ;;
    *) set -- "$@" "$given" ;;
  esac
done
export FONTCONFIG_FILE=${OUT}/fonts.conf LD_LIBRARY_PATH=${LIBRARIES}
exec ${OUT}/headless_shell --headless --no-sandbox --disable-dev-shm-usage --disable-gpu \\
  --ignore-certificate-errors-spki-list=MARKER_KEY "$@"
`, { mode: 0o755 });
fs.writeFileSync(OUT + '/complete', '');
