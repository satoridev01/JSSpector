'use strict';
// Preloaded into every Node process of a run of the project's own tests. In the process that is the
// test runner (Jest, Vitest, Mocha or `node --test`, whatever script started it) it adds the
// runner's own machine-readable output, and it appends one line of JSON for each test to
// JSS_TEST_RESULTS. Mocha and Node load this same file as their reporter.
const { existsSync, openSync, readFileSync, realpathSync, writeSync } = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const results = process.env.JSS_TEST_RESULTS;
// The file that runs only asks the app, so nothing that the app holds open may keep the runner.
// Vitest ends without help.
const ends = (option) => process.env.JSS_TEST_ENDS ? [option] : [];
let file;
// Written with the next line, or never: a test may have replaced the file system.
let kept = '';
const write = (line) => {
  kept += JSON.stringify(line) + '\n';
  try {
    // Then this folder is not there.
    if (!existsSync(path.dirname(results))) return;
    file ??= openSync(results, 'a');
    writeSync(file, kept);
    kept = '';
  } catch {
    // An error here would be one of the test.
  }
};
let tests = 0;
const record = (file, name, state, message, linter = false) => {
  tests += 1;
  write({
    file: file || '', name: (name || '').trim(), state, linter, message: String(message || '').slice(0, 4000),
  });
};

// Jest and Vitest write the same report, once, when the run is over.
function readReport(report) {
  if (!existsSync(report)) return;
  for (const file of JSON.parse(readFileSync(report, 'utf8')).testResults) {
    const ofFile = file.assertionResults;
    for (const test of ofFile) {
      const state = ['passed', 'failed'].includes(test.status) ? test.status : 'skipped';
      // jest-runner-eslint and its like have a result for each file or mistake, with a name that no
      // test has.
      const linter = !(test.ancestorTitles || []).length && test.fullName !== test.title;
      record(file.name, linter ? test.title : test.fullName, state, (test.failureMessages || []).join('\n'), linter);
    }
    // It did not load, or it failed outside its tests.
    if (file.status === 'failed' && !ofFile.some((test) => test.status === 'failed')) {
      record(file.name, '', 'failed', file.message);
    }
  }
}

function mocha(runner) {
  const add = (state) => (test, error) =>
    record(test.file || (test.parent && test.parent.file), test.fullTitle(), state, error && (error.stack || error));
  runner.on('pass', add('passed'));
  runner.on('fail', add('failed'));
  runner.on('pending', add('skipped'));
}

async function* node(events) {
  const names = [];
  const stderr = {};
  for await (const { type, data } of events) {
    if (type === 'test:start') names.length = data.nesting, names.push(data.name);
    const file = data.file && path.resolve(data.file);
    if (type === 'test:stderr') stderr[file] = (stderr[file] || '') + data.message;
    if (!/^test:(pass|fail)$/.test(type)) continue;
    const error = data.details.error;
    // A group is none, but one of its hooks may fail.
    const ownError = error && error.failureType !== 'subtestsFailed';
    if (data.details.type === 'suite' && !ownError) continue;
    // Why a hook kept it from running stands in the output, not here.
    const cancelled = error && error.failureType === 'cancelledByParent';
    const cause = error && error.cause;
    const skipped = data.skip !== undefined || data.todo !== undefined;
    // A file that did not load is reported like a test with the name of the file.
    const unloaded = path.resolve(data.name) === file;
    record(file, unloaded ? '' : [...names.slice(0, data.nesting), data.name].join(' '),
      skipped ? 'skipped' : type === 'test:pass' ? 'passed' : 'failed',
      cancelled ? '' : unloaded && stderr[file] || cause && (cause.stack || cause) || error);
  }
}

// Mocha constructs its reporter with the runner. Node calls it with the events, unless it looks like
// a class.
module.exports = function reporter(source) {
  return source[Symbol.asyncIterator] ? node(source) : mocha(source);
};
delete module.exports.prototype.constructor;

const main = process.argv[1] && existsSync(process.argv[1]) ? realpathSync(process.argv[1]) : '';
const runner = (/[\\/]node_modules[\\/](jest|jest-cli|vitest|mocha)[\\/](?:bin[\\/])?[^\\/]+$/.exec(main) || [])[1];
if (runner && !process.argv.includes('--reporter=' + __filename)) {
  // Every test has to run, also after a failure, and a runner takes only one place for its results:
  // the project's own options for this go.
  const own = {
    mocha: /^(-R|-O|-b|--(reporter|reporter-options?|bail))$/,
    vitest: /^--(reporter|outputFile|bail)$/,
  }[runner] || /^(-b|-o|--(json|outputFile|bail|onlyChanged|changedSince|lastCommit))$/;
  const hasValue = /^(-R|-O|--(reporter|reporter-options?|outputFile(\.\w+)?|changedSince))$/;
  for (let at = 2; at < process.argv.length;) {
    const [arg, next] = process.argv.slice(at);
    if (!own.test(arg.split(/[=.]/)[0])) at += 1;
    else process.argv.splice(at, hasValue.test(arg) || /^\d+$/.test(next) ? 2 : 1);
  }
  const report = results + '.' + process.pid;
  process.argv.push(...{
    mocha: ['--no-bail', '--reporter=' + __filename, ...ends('--exit')],
    vitest: ['--bail=0', '--reporter=default', '--reporter=json', '--outputFile=' + report],
  }[runner] || ['--bail=0', '--json', '--outputFile=' + report, ...ends('--forceExit')]);
  write({ framework: runner === 'jest-cli' ? 'jest' : runner });
  process.on('exit', () => readReport(report));
} else if (process.execArgv.includes('--test') && !process.execArgv.includes('--test-reporter=' + __filename)
    && process.allowedNodeEnvironmentFlags.has('--test-reporter')) {
  // Node reads its reporters from its own flags, so it starts again with one more.
  write({ framework: 'node-test' });
  const has = (flag) => process.execArgv.some((arg) => arg === flag || arg.startsWith(flag + '='));
  const [major, minor] = process.versions.node.split('.').map(Number);
  const { status } = spawnSync(process.execPath, [...process.execArgv,
    ...(major > 21 || major === 20 && minor > 13 ? ends('--test-force-exit') : []),
    ...(has('--test-reporter') ? [] : ['--test-reporter=spec']),
    ...(has('--test-reporter-destination') ? [] : ['--test-reporter-destination=stdout']),
    '--test-reporter=' + __filename, '--test-reporter-destination=' + results + '.unused',
    ...process.argv.slice(1)], { stdio: 'inherit' });
  process.exit(status === null ? 1 : status);
}
// Shows when some are not written: then the exit code counts too.
process.on('exit', () => {
  if (tests) write({ tests });
});
