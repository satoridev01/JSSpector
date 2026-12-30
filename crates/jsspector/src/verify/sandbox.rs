//! The execution side of `--verify`: prepare the scanned repo, start the app, drive the derived
//! requests and tear everything down. The default Docker runtime keeps traffic on a private
//! network. `JSS_VERIFY_RUNTIME=local` is for an already-disposable CI sandbox such as a Satori job:
//! it reads the repository Dockerfile's package setup and exposed port, then runs the app as a child
//! process in that same sandbox without requiring nested Docker. Local execution is refused on an
//! ordinary host because a verified command injection would otherwise run with the developer's own
//! operating-system permissions.

use super::mcp::{self, McpDiscovery};
use super::payload::{self, Attempt, Canary, Signal};
use super::plan::{Entry, Method, Probe};
use super::program::{self, Setting};
use super::{ControlObservation, Outcome, Reproduction};
use fs2::FileExt;
use serde::Deserialize;
use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What an app was given until it started.
#[derive(Clone, Default)]
struct Lacked {
    env: Vec<RequiredEnv>,
    stub_missing_modules: bool,
    mongodb_callback_promises: bool,
    scratch_dirs: Vec<String>,
    cert_files: Vec<(String, bool)>,
    cred_files: Vec<String>,
    config_files: Vec<ConfigStage>,
}

/// [`Lacked`] of each app that this process has started, by [`Session::identity`].
static LACKED: std::sync::Mutex<std::collections::BTreeMap<String, Lacked>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The apps of this process, by [`Session::identity`], that could only be built again in an image.
static BUILT_BY_IMAGE: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

impl Lacked {
    fn of(identity: &str) -> Self {
        let known = LACKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        known.get(identity).cloned().unwrap_or_default()
    }

    fn remember(self, identity: &str) {
        let mut known = LACKED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        known.insert(identity.to_owned(), self);
    }
}

mod auth;
mod browser;
mod build_log;
mod by_pattern;
mod filter_code;
mod helper;
mod init_steps;
mod look;
mod marks;
mod oracles;
mod own_page;
mod ownership;
mod page_browser;
mod production;
mod project_tests;
mod records;
mod remedies;
mod routes;
mod runtime;
mod settings;
mod shell_line;
mod start_model;
mod start_needs;
mod start_rounds;
mod start_said;
mod start_settings;
mod start_targets;
mod start_values;
mod start_workspace;
mod test_bench;
mod test_script;
mod wall;
mod ways_in;
pub(super) use browser::*;
pub use marks::mark_all;
use marks::{BUILD_FAILED, BUILD_LOG, CleanImage};
pub use page_browser::{needs_page_browser, with_browser_for};
pub(super) use project_tests::*;
pub(super) use runtime::*;
pub use start_model::Adviser;
pub use start_rounds::{Launch, Start, start_told, started_by_rounds, tell_start};
pub(super) use start_said::telling;
pub use test_bench::TestRuns;
pub(super) use test_bench::*;

/// A monotonic request counter, used to give every driven request a distinct `X-Forwarded-For` so a
/// per-IP rate limiter never throttles the scanner's own probe volume (see [`request_spec`]).
static REQUEST_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// A monotonic counter giving every exact exploit replay its own marker token
/// (see [`Session::fresh_replay_token`]).
static REPLAY_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Where a replayed request comes from. The verifier reaches the app from its own host over
/// loopback; a repair that closes the app to other clients (binding it to loopback, refusing a
/// foreign `Host`, not granting a foreign origin the response) still lets that request through,
/// and can only be judged from the clients it shuts out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Vantage {
    /// The verifier on the app's host, over loopback.
    #[default]
    Local,
    /// A client on another machine: the request arrives at one of this host's non-loopback
    /// addresses, claiming a local `Host`, which a remote client is free to send.
    Remote,
    /// A web page whose own name was rebound to the app's address (DNS rebinding): the request
    /// comes from a browser on this host over loopback, with the page's foreign `Host`.
    Rebinding,
    /// A cross-origin web page in a browser on this host: loopback, with a foreign `Origin`. The
    /// page reads the response only when its CORS header grants that origin.
    CrossOrigin,
}

/// The foreign name a [`Vantage::Rebinding`] or [`Vantage::CrossOrigin`] request carries.
pub(super) const FOREIGN_HOST: &str = "jss-foreign.invalid";

const BASE_IMAGE: &str = "node:22-slim";
const DEFAULT_NODE_MAJOR: u32 = 22;
/// The oldest Node a failed launch is retried on for a repository that pins an older runtime: the
/// launch shim is preloaded through `NODE_OPTIONS`, which Node supports from 8.
const MIN_FALLBACK_NODE_MAJOR: u32 = 8;
/// Seconds one launch attempt waits for the app to listen, when the startup budget allows it.
const LISTEN_WAIT_S: u64 = 90;
/// So long a command that nobody waits for has to start its program and call the marker.
const LATE_CALL: Duration = Duration::from_secs(5);
/// How long one readiness probe keeps retrying inside the container before it reports back.
const LISTEN_PROBE_WINDOW_MS: u64 = 3_000;

/// How often an app that a request ends is started again under one session's attacks.
const MOST_STARTS: u32 = 6;

const VERIFY_RUN_LABEL_KEY: &str = "ci.satori.jsspector.verify-run";
const DB_IMAGE: &str = "mongo:6";
/// Its files are in memory as well, and count: MongoDB lays out 300 MB of journal before anything
/// happens. With 512 MB its shell was ended at once on a computer that has no swap to give.
const DATABASE_MEMORY: &str = "1g";
/// Of the app's container, in which it is also compiled again with the watched call or a repair. Node
/// takes half of a gigabyte for its heap when there is one, and the compiler of a larger project ends
/// for want of memory: [`REBUILD_HEAP`] gives it more.
const APP_MEMORY: &str = "3g";
const REBUILD_HEAP: &str = "export NODE_OPTIONS=--max-old-space-size=2048";
const DB_ALIASES: [&str; 4] = ["mongo", "mongodb", "db", "database"];
const DB_NAME: &str = "jssverifydb";
const REDIS_IMAGE: &str = "redis:7-alpine";
/// The MongoDB server the local runtime provisions on demand when an app needs a database and none
/// is installed. 7.0 is the oldest series published for Debian 12 (the image Satori runs) and speaks
/// the same wire protocol as the Docker runtime's `mongo:6` sidecar.
const LOCAL_MONGO_VERSION: &str = "7.0.28";
/// Downloads the `mongod` build for the host's OS, distribution and architecture.
const LOCAL_MONGO_DOWNLOADER: &str = "mongodb-memory-server-core@11.3.0";
/// The MongoDB shell provisioned alongside it, as MongoDB's own standalone build.
const LOCAL_MONGOSH_VERSION: &str = "2.13.0";
/// The Redis server the local runtime builds from source on demand: the series of the Docker
/// runtime's `redis:7-alpine` sidecar.
const LOCAL_REDIS_VERSION: &str = "7.2.11";

/// Enable full (level 2) profiling on every application database, so the server records the namespace
/// of every command it receives. Used to discover which collection a read-only sink actually queries.
const ENABLE_PROFILING_SCRIPT: &str = "db.getMongo().getDBNames().forEach(function(n){\
    if(['admin','local','config'].indexOf(n)>=0)return;\
    try{db.getSiblingDB(n).setProfilingLevel(2);}catch(e){}\
  });";

/// A mongosh script that reads the profiler and, for every recorded query whose filter references
/// the per-run sentinel `absent` (the injected field's benign `{$eq:<absent>}` value), inserts one
/// document the query selects: each scalar equality is copied verbatim and the one operator field
/// that references the sentinel is set to a present value, so the later match-all `{$ne:<absent>}`
/// returns it while the `{$eq:<absent>}`/`{$in:[]}` controls do not. A filter field that is itself an
/// object referencing the sentinel is the injected field; other operator fields (an earlier guard's
/// `{verified:true}` does not reference the sentinel, so it is skipped and left off the document,
/// keeping the planted record reachable past the guard). `absent` is 24 hex characters, so it needs
/// no escaping. Collection resolution covers find/count/findAndModify/update/delete/distinct; the
/// profiler is then disabled and its capped log dropped.
///
/// `value` is that present value: letters, digits and the signs of an address, so it needs no escaping either.
/// The field may stand below one of the alternatives of an `$or`, or in a part of an `$and`.
///
/// A unique index on another field lets only one record be without it, and the one of the control before may
/// be that one: the record then gets a value of its own for each such field.
fn nosql_lookup_seed_script(absent: &str, value: &str) -> String {
    format!(
        "var ABSENT='{absent}';var planted=0,seen=0,said='';\
         function put(col,doc){{\
           try{{col.insertOne(doc);return true;}}catch(e1){{said=String(e1.code||e1.message).slice(0,60);}}\
           var filled=false;\
           col.getIndexes().forEach(function(index){{\
             if(!index.unique||index.sparse||index.partialFilterExpression)return;\
             Object.keys(index.key).forEach(function(name){{\
               var steps=name.split('.'),last=steps.pop(),at=doc;\
               steps.forEach(function(step){{if(at&&typeof at==='object'){{if(!(step in at))at[step]={{}};at=at[step];}}}});\
               if(!at||typeof at!=='object'||last in at)return;\
               at[last]='7'+String(Math.floor(Math.random()*1e9)+1e9).slice(1);filled=true;}});}});\
           if(!filled)return false;\
           try{{col.insertOne(doc);return true;}}catch(e2){{said=String(e2.code||e2.message).slice(0,60);return false;}}}}\
         function flat(filter,out){{Object.keys(filter).forEach(function(k){{\
           var v=filter[k];\
           if((k==='$or'||k==='$and')&&Array.isArray(v)){{v.forEach(function(part){{\
             if(part&&typeof part==='object'&&(k==='$and'||JSON.stringify(part).indexOf(ABSENT)>=0))flat(part,out);}});}}\
           else{{out[k]=v;}}}});return out;}}\
         db.getMongo().getDBNames().forEach(function(n){{\
           if(['admin','local','config'].indexOf(n)>=0)return;\
           var d=db.getSiblingDB(n);\
           try{{d.getCollection('system.profile').find({{}}).forEach(function(e){{\
             if(!e.command)return;\
             var c=e.command;\
             var coll=c.find||c.count||c.findAndModify||c.findandmodify||c.update||c.delete||c.distinct;\
             if(!coll&&e.ns){{var p=e.ns.split('.');p.shift();coll=p.join('.');}}\
             if(typeof coll!=='string'||coll.indexOf('system.')===0)return;\
             var filter=c.filter||c.query;\
             if(!filter&&c.updates&&c.updates[0])filter=c.updates[0].q;\
             if(!filter&&c.deletes&&c.deletes[0])filter=c.deletes[0].q;\
             if(!filter||typeof filter!=='object')return;\
             if(JSON.stringify(filter).indexOf(ABSENT)<0)return;\
             filter=flat(filter,{{}});seen++;\
             var doc={{jss_seed:1}};var injected=false;\
             Object.keys(filter).forEach(function(k){{\
               if(k.charAt(0)==='$')return;\
               var v=filter[k];\
               if(v&&typeof v==='object'&&!Array.isArray(v)){{\
                 if(JSON.stringify(v).indexOf(ABSENT)>=0){{\
                   if(k==='_id'){{doc[k]=ObjectId();doc.id=doc[k].toString();\
                     doc.mid='/u/'+doc.id;doc.pl=[];}}\
                   else{{doc[k]='{value}';}}injected=true;}}\
               }}else if(v!==null&&typeof v!=='object'){{doc[k]=v;}}\
             }});\
             if(injected&&put(d.getCollection(coll),doc))planted++;\
           }});}}catch(e){{}}\
           try{{d.setProfilingLevel(0);}}catch(e){{}}\
           try{{d.getCollection('system.profile').drop();}}catch(e){{}}\
         }});print('seen='+seen+(said?' refused='+said:'')+' planted='+planted);"
    )
}

/// Read the profiler log, seed one document into every (otherwise empty) collection a profiled command
/// targeted — resolving the collection from the command's own field first, falling back to the `ns` —
/// then disable profiling and drop its capped log so only the seeded documents remain.
///
/// The seed document is shaped from the profiled command's own filter so it satisfies the query's
/// non-injected constraints: a plain equality (`{status:"active"}`) is copied verbatim, a range
/// (`{expires:{$gt:now}}`) is seeded with a value that satisfies it (a far-future date or a larger
/// number), and any other operator field (the probed field, which the benign control sends as
/// `{$eq:<absent>}`) is seeded with a neutral sentinel distinct from the injected token. Without this,
/// a query with a second required clause (an unexpired-token window, an owner id) never matches the
/// generic placeholder document and the match-all/match-none differential has nothing to observe. The
/// sentinel and derived values come only from the observed query, so nothing is tied to a target.
const SEED_PROFILED_SCRIPT: &str = "db.getMongo().getDBNames().forEach(function(n){\
    if(['admin','local','config'].indexOf(n)>=0)return;\
    var d=db.getSiblingDB(n);\
    var seeds={};\
    function satisfy(v){\
      if(v&&typeof v==='object'&&!Array.isArray(v)&&!(v instanceof Date)){\
        var ks=Object.keys(v);\
        var isOp=ks.length>0&&ks.every(function(k){return k.charAt(0)==='$';});\
        if(isOp){\
          if('$gt' in v||'$gte' in v){var b=('$gt' in v)?v.$gt:v.$gte;\
            if(b instanceof Date)return new Date(b.getTime()+31536000000);\
            if(typeof b==='number')return b+1000000000;return b;}\
          if('$lt' in v||'$lte' in v){var c2=('$lt' in v)?v.$lt:v.$lte;\
            if(c2 instanceof Date)return new Date(c2.getTime()-31536000000);\
            if(typeof c2==='number')return c2-1000000000;return c2;}\
          if('$in' in v&&Array.isArray(v.$in)&&v.$in.length>0)return v.$in[0];\
          return 'jss_seed';\
        }\
      }\
      return v;\
    }\
    try{d.getCollection('system.profile').find({}).forEach(function(e){\
      var c=null,f=null;\
      if(e.command){c=e.command.find||e.command.findAndModify||e.command.count||\
        e.command.aggregate||e.command.distinct||e.command.update||e.command.delete;\
        f=e.command.filter||e.command.query;}\
      if(!c&&e.ns){var p=e.ns.split('.');p.shift();c=p.join('.');}\
      if(typeof c!=='string'||c.indexOf('system.')===0)return;\
      var doc=seeds[c]||{jss_seed:1};\
      if(f&&typeof f==='object'){Object.keys(f).forEach(function(k){\
        if(k.charAt(0)==='$')return;\
        if(!doc.hasOwnProperty(k)||doc[k]==='jss_seed'){\
          try{doc[k]=satisfy(f[k]);}catch(e2){}}\
      });}\
      seeds[c]=doc;\
    });}catch(e){}\
    Object.keys(seeds).forEach(function(c){\
      try{if(d.getCollection(c).countDocuments({})===0)\
        d.getCollection(c).insertOne(seeds[c]);}catch(e){}\
    });\
    try{d.setProfilingLevel(0);}catch(e){}\
    try{d.getCollection('system.profile').drop();}catch(e){}\
  });";
const REDIS_ALIASES: [&str; 2] = ["redis", "cache"];
const LOCAL_FIXTURE_LOCK: &str = "jsspector-local-verify.lock";
const LOCAL_FIXTURE_MANIFEST: &str = "jsspector-local-fixtures.json";

/// Whether a Docker daemon is reachable. The CLI on some platforms exits 0 even when it cannot
/// connect, so this checks that `docker info` actually printed a server version, not an error.
pub fn available() -> bool {
    if local_runtime_requested() {
        return Command::new("node")
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success());
    }
    let Ok(output) = Command::new("docker")
        .args(["info", "--format", "{{.ServerVersion}}"])
        .output()
    else {
        return false;
    };
    let version = String::from_utf8_lossy(&output.stdout);
    let version = version.trim();
    // A real version starts with a digit; an error (or empty) does not.
    output.status.success() && version.bytes().next().is_some_and(|b| b.is_ascii_digit())
}

fn command_available(command: &str) -> bool {
    Command::new(command)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn available_local_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .map_err(|error| format!("reserving a local marker port: {error}"))?;
    listener
        .local_addr()
        .map(|address| address.port())
        .map_err(|error| format!("reading the local marker port: {error}"))
}

/// The TCP ports this host listens on, whoever owns them. The probe that looks for the
/// application's port reads the kernel's table, so this has to know every port in it: `lsof` shows
/// an ordinary user no process of others, and a service of root would be taken for the application.
fn local_listening_ports() -> Vec<u16> {
    listening_ports(&["/proc/net/tcp", "/proc/net/tcp6"])
}

/// The ports in these files of the kernel, else those that `lsof` shows.
fn listening_ports(tables: &[&str]) -> Vec<u16> {
    let table = tables
        .iter()
        .filter_map(|file| std::fs::read_to_string(file).ok())
        .collect::<String>();
    if !table.is_empty() {
        return proc_listening_ports(&table);
    }
    // No such table (macOS), and there the probe has only the ports of `lsof` as well.
    let Ok(output) = Command::new("lsof")
        .args(["-nP", "-iTCP", "-sTCP:LISTEN"])
        .output()
    else {
        return Vec::new();
    };
    lsof_listening_ports(&String::from_utf8_lossy(&output.stdout))
}

/// The TCP ports the processes of `group` listen on, or `None` when `lsof` cannot tell.
fn local_group_listening_ports(group: u32) -> Option<Vec<u16>> {
    let output = Command::new("lsof")
        .args([
            "-nP",
            "-a",
            "-g",
            &group.to_string(),
            "-iTCP",
            "-sTCP:LISTEN",
        ])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    // `lsof` exits 1 both when nothing matches and on errors; only the former prints nothing
    // and is still a known answer (the application does not listen yet).
    (output.status.success() || stdout.trim().is_empty()).then(|| lsof_listening_ports(&stdout))
}

fn proc_listening_ports(table: &str) -> Vec<u16> {
    let mut ports = table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace().skip(1);
            let (address, port) = fields.next()?.rsplit_once(':')?;
            // The probe looks at these only: every address, `127.0.0.1` and `::1`.
            let probed = address.chars().all(|digit| digit == '0')
                || ["0100007F", "00000000000000000000000001000000"].contains(&address);
            // `0A` is a socket that listens.
            (fields.nth(1)? == "0A" && probed).then(|| u16::from_str_radix(port, 16).ok())?
        })
        .collect::<Vec<_>>();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn lsof_listening_ports(listing: &str) -> Vec<u16> {
    let mut ports = listing
        .lines()
        .skip(1)
        .filter_map(|line| {
            line.split_whitespace().find_map(|field| {
                field
                    .rsplit_once(':')
                    .and_then(|(_, port)| port.parse::<u16>().ok())
            })
        })
        .collect::<Vec<_>>();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn local_excluded_ports(
    baseline: &[u16],
    marker: Option<u16>,
    has_db: bool,
    has_redis: bool,
) -> Vec<u16> {
    let mut ports = baseline.to_vec();
    ports.extend(marker);
    ports.extend(has_db.then_some(27017));
    ports.extend(has_redis.then_some(6379));
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn wait_local_service(child: &mut Child, port: u16, name: &str) -> Result<(), String> {
    for _ in 0..80 {
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!(
                "local {name} exited before it was ready ({status})"
            ));
        }
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err(format!(
        "local {name} did not listen on port {port} within 20s"
    ))
}

/// Set by `scan --local`: run apps in this already-disposable environment instead of Docker.
static LOCAL_RUNTIME: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Selects the local runtime for this process (`scan --local`).
pub(super) fn request_local_runtime() {
    LOCAL_RUNTIME.store(true, std::sync::atomic::Ordering::Relaxed);
}

const LOCAL_RUNTIME_REFUSAL: &str = "--local executes untrusted repository code as the current OS user and is refused outside a disposable container; start Docker, or set JSS_VERIFY_DISPOSABLE=1 only inside a disposable VM/container";

fn local_runtime_is_disposable(acknowledgement: Option<&str>, in_container: bool) -> bool {
    acknowledgement.is_some_and(|value| value == "1") || in_container
}

fn local_runtime_selected() -> bool {
    LOCAL_RUNTIME.load(std::sync::atomic::Ordering::Relaxed)
        || std::env::var("JSS_VERIFY_RUNTIME").is_ok_and(|value| value == "local")
}

/// Why a requested local runtime may not start. A Docker container is already a disposable OS
/// boundary; other disposable workers must acknowledge that property explicitly.
pub(super) fn local_runtime_refusal() -> Option<&'static str> {
    let acknowledgement = std::env::var("JSS_VERIFY_DISPOSABLE").ok();
    (local_runtime_selected()
        && !local_runtime_is_disposable(
            acknowledgement.as_deref(),
            std::path::Path::new("/.dockerenv").is_file(),
        ))
    .then_some(LOCAL_RUNTIME_REFUSAL)
}

/// Whether apps run in this environment rather than in Docker: `scan --local`, or
/// `JSS_VERIFY_RUNTIME=local` (kept for existing scripts and for the self-heal controller's
/// re-invocation).
pub(super) fn local_runtime_requested() -> bool {
    local_runtime_selected() && local_runtime_refusal().is_none()
}

/// Where the MCP server of a session answers.
#[derive(Debug, Clone)]
struct McpEndpoint {
    transport: String,
    path: String,
    /// The command that starts the server, when it speaks only stdio and answers through the
    /// bridge: what a reproduction runs, since a reader has no bridge.
    stdio: Option<Vec<String>>,
}

/// What the MCP calls made for one candidate came back as.
#[derive(Debug, Default)]
struct McpCalls {
    total: usize,
    /// Calls the tool's input schema rejected (status 422): the payload never reached the handler.
    rejected: usize,
    /// The first rejection's text, for the reason a candidate is skipped with.
    first_rejection: Option<String>,
}

/// A second, still-internal Docker network used only for the legitimate SSRF control. Its address
/// is drawn from a globally routable-looking range, so a correct private-address guard permits it,
/// but `--internal` keeps every byte inside Docker. The marker is reachable there under a stable
/// public-looking name. Use plain HTTP for this functional control: the original SSRF sinks accept
/// it, it avoids coupling fix proof to a runtime's custom-CA support, and a fix that silently drops
/// legitimate HTTP URLs must fail the control.
#[derive(Debug, Clone)]
struct BenignNetwork {
    name: String,
    subnet: String,
    marker_ip: String,
}

const BENIGN_SSRF_HOST: &str = "public.callback.satori.ci";
const BENIGN_SSRF_URL: &str = "http://public.callback.satori.ci/";
/// The ordinary path a fixed-upstream SSRF route is driven with (see
/// [`payload::fixed_upstream_benign_from_verified_ssrf`]).
const FIXED_UPSTREAM_BENIGN_PATH: &str = "jsspector-benign";
const SSRF_REBIND_HOST: &str = "rebind.callback.satori.ci";
const SSRF_REBIND_URL: &str = "http://rebind.callback.satori.ci/";

/// Gives each concurrent session its own tiny public-looking subnet. FNV-1a is sufficient here:
/// this is namespace allocation, not a security boundary, and the full session id remains in the
/// Docker network name. With 2,097,152 possible /29s and at most a few dozen live sessions, overlap
/// is vanishingly unlikely; Docker still rejects an overlap rather than joining two sessions.
fn benign_network(id: &str) -> BenignNetwork {
    let mut hash = 0x811c_9dc5_u32;
    for byte in id.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    let second = (hash >> 24) & 0xff;
    let third = (hash >> 16) & 0xff;
    let fourth = ((hash >> 11) & 0x1f) * 8;
    BenignNetwork {
        name: format!("jss-verify-public-{id}"),
        subnet: format!("11.{second}.{third}.{fourth}/29"),
        marker_ip: format!("11.{second}.{third}.{}", fourth + 2),
    }
}

/// Makes an internal network: DNS between its members, no route to the internet. Docker's own
/// address pools have room for about thirty networks on a whole computer, and several engines side
/// by side use them up: then a small subnet beside those pools serves as well.
fn create_private_network(name: &str) -> Result<(), String> {
    let mut tried = docker(&["network", "create", "--internal", name]);
    for subnet in spare_subnets(name) {
        if !matches!(&tried, Err(error) if error.contains("address pool")) {
            break;
        }
        if let Ok(id) = docker(&["network", "create", "--internal", "--subnet", &subnet, name]) {
            tried = Ok(id);
        }
    }
    tried
        .map(drop)
        .map_err(|error| format!("could not create the private network: {error}"))
}

/// Small private subnets for one network, spread by its name like [`benign_network`].
fn spare_subnets(name: &str) -> [String; 4] {
    std::array::from_fn(|index| {
        let mut hash = 0x811c_9dc5_u32;
        for byte in name.bytes().chain(index.to_be_bytes()) {
            hash ^= u32::from(byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        let [second, third, fourth, _] = hash.to_be_bytes();
        format!("10.{second}.{third}.{}/27", fourth & 0xe0)
    })
}

/// A built image, a private network, a marker service and a running app — launched fresh for one
/// finding's own attempts, never shared with another finding's (see `acquire_http_session`, which
/// tears down and relaunches rather than reusing a live session across findings, even on the same
/// app). [`Self::teardown`] removes all of it; [`Drop`] is a backstop.
pub struct Session {
    runtime: Runtime,
    tag: String,
    network: String,
    benign_network: Option<BenignNetwork>,
    app: String,
    /// Docker runtime: the browser container a reflected XSS is loaded in, on the app's private
    /// network, started on the first reflected-XSS probe.
    xss_browser: Option<String>,
    /// The browser that the app itself drives, when the finding is at its page.
    page_browser: Option<page_browser::PageBrowser>,
    /// socket.io events whose emit was never acked (see [`Session::socket_ack_wait`]).
    socket_unacked: RefCell<std::collections::BTreeSet<String>>,
    /// MCP discovery by candidate paths; a failure is kept too, so it is not repeated.
    mcp_discovery: RefCell<std::collections::BTreeMap<String, Result<McpDiscovery, String>>>,
    /// The MCP endpoint attempts are sent to: where the latest discovery found the server.
    mcp_endpoint: RefCell<Option<McpEndpoint>>,
    /// The concrete (tool, argument) probe an MCP exercise verified, so a fix is proven against
    /// that exact call rather than the open one the finding was planned as.
    mcp_resolved: RefCell<Option<Probe>>,
    /// Requests left for the candidate being tried; `None` is unbounded.
    attempt_budget: std::cell::Cell<Option<usize>>,
    /// How often the app was started again under the attacks, because one of them had ended it.
    started_again: std::cell::Cell<u32>,
    /// The exact source expression this finding names.  Every positive proof must observe its token
    /// during the same driven request as the exploitation effect.
    sink_binding: Option<super::sink_binding::Binding>,
    /// The markers of all findings of the run, which the app's image has.
    marks: Option<std::rc::Rc<marks::Marks>>,
    /// The marker of the finding at hand is one of them, and not one that was put into the running app.
    marker_of_the_image: bool,
    /// The same image without them, for the project's own tests.
    clean_image: Option<CleanImage>,
    /// The app cannot be built where it runs: each change of its code gets an image of its own.
    built_by_image: bool,
    /// What a launch of this app is known by in this process: its checkout and [`launch_identity`].
    identity: String,
    last_sink_hit: std::cell::Cell<bool>,
    /// How many requests in a row did not hit the marker, and what the last one was answered.
    without_a_hit: std::cell::Cell<(u32, Option<Answered>)>,
    /// What the app has asked for that only a page of its own has.
    own_page: RefCell<own_page::OwnPage>,
    /// The text of the project's sources, read once.
    sources: std::cell::OnceCell<String>,
    proof_sink_hit: std::cell::Cell<bool>,
    unbound_effect: std::cell::Cell<bool>,
    /// The concrete request that most recently verified this finding. Fix proof replays this exact
    /// request after each relaunch instead of searching the complete payload/route matrix again.
    /// Complex differential oracles that do not verify through [`Self::send`] leave this empty and
    /// use their corresponding exact replay state below.
    last_verified_attempt: RefCell<Option<Attempt>>,
    /// The timings (attack, literal control, repeat) of the last slow-response proof, in
    /// milliseconds.
    slow_timings: std::cell::Cell<Option<(u64, u64, u64)>>,
    /// What the last persisted-fields proof saw, for its evidence.
    persisted_evidence: RefCell<Option<String>>,
    /// The exact three-leg path-read differential that verified. Fix trials replay this winner
    /// instead of regenerating every depth, extension and sibling combination.
    last_verified_read_oracle: RefCell<Option<payload::ReadOracle>>,
    /// The attack that proved an SQL injection, with the others that fit its place.
    last_verified_sql: RefCell<Option<look::SqlWinner>>,
    /// Counts the requests of SQL proofs, so that each carries numbers of its own.
    sql_serial: std::cell::Cell<u32>,
    /// Every input that the finding names, for the case that the planned one does not arrive.
    named_inputs: Vec<jss_core::InputLoc>,
    /// The quote around the value in a shell command, once a look has seen it: a fix is tried with
    /// the other spellings of the same place.
    command_quote: RefCell<Option<Option<char>>>,
    /// The refusals of the finding that is being attacked (see [`wall::Wall`]).
    wall: RefCell<wall::Wall>,
    /// What the marker wrote of the arguments during the last request.
    last_look: RefCell<Vec<super::arrives::Call>>,
    /// How this app was entered (see [`ways_in`]).
    ways: RefCell<ways_in::WaysIn>,
    /// Which routes this app has (see [`routes`]), and the records that they take (see [`records`]).
    routes: RefCell<routes::Known>,
    records: RefCell<records::Records>,
    /// A harmless resource-creation request needed before a query/evaluator route can run (for
    /// example, create one model cell before `/query` can evaluate an expression). Kept so fix
    /// relaunches and the displayed PoC repeat the same prerequisite deterministically.
    probe_setup: RefCell<Vec<Attempt>>,
    /// Transport/driver failures observed while exercising the current finding. A negative verdict
    /// is conclusive only when every request the verifier relied on was actually driven.
    driver_errors: RefCell<Vec<String>>,
    driver_successes: std::cell::Cell<usize>,
    /// MCP calls made for the candidate being tried (see [`McpCalls`]).
    mcp_calls: RefCell<McpCalls>,
    /// The session was launched through the stdio bridge (see [`super::stdio`]) rather than as the
    /// app itself: the MCP server is the bridge's child, and its state says whether one started.
    stdio_bridge: bool,
    /// The command the bridge found to start the stdio server, once it reported one.
    mcp_stdio: RefCell<Option<Vec<String>>>,
    marker: String,
    db: Option<String>,
    db_env: Vec<(String, String)>,
    redis: Option<String>,
    redis_env: Vec<(String, String)>,
    /// SQL databases the app needs before it listens (container name, plan); see
    /// [`super::services`]. Docker runtime only.
    sql: Vec<(String, super::services::SqlSidecar)>,
    /// Extra network aliases for the MongoDB sidecar (the Compose service names the app uses).
    mongo_aliases: Vec<String>,
    /// The MongoDB image the repository pins (Compose or CI); [`DB_IMAGE`] otherwise.
    mongo_image: Option<String>,
    /// Database names the app connects to by name in its own source (`mongodb://host/<name>`). A
    /// read-only query sink against such a database never writes, so MongoDB never creates it on disk
    /// and `listDatabases` (and so `getDBNames()`) omits it. Naming it lets the verifier enable
    /// profiling on the exact database the sink queries, so the query is recorded and its collection
    /// can be seeded for the match-all/match-none differential. Discovered by [`mongo_database_names`].
    mongo_databases: Vec<String>,
    /// The shell the MongoDB image ships (`mongosh` from 5.0 on, `mongo` before), found once.
    mongo_shell: std::cell::Cell<Option<&'static str>>,
    /// The app's environment for those databases (from its Compose service and its own
    /// `process.env` reads), applied after the generic database variables.
    service_env: Vec<(String, String)>,
    canary: Canary,
    /// The container port the app listens on: the one we ask for via `PORT`, or, for an app that
    /// fixes its own, the one port it is found listening on (see [`listening_probe_excluding`]).
    port: u16,
    /// Bumped per probe, so one probe's write/service marker never confirms another's.
    nonce: u32,
    /// For an app that drops root at startup (`process.setuid`/`setgid` to a uid/gid read from the
    /// environment), the non-root `uid:gid` to run the container as, so that privilege drop is a
    /// genuine no-op to the identity the process already holds — it ends up as the unprivileged user
    /// it meant to become, with nothing bypassed. `None` when the app performs no privilege drop.
    run_as: Option<(u32, u32)>,
    /// Environment the app's deployment supplies that the sandbox must reproduce for startup to
    /// succeed honestly (the uid/gid/port variables a privilege-dropping app reads). Seeded into
    /// every launch attempt.
    base_env: Vec<RequiredEnv>,
    /// The app was started again with the settings of its gate (see [`Self::configure_the_gate`]).
    gate_configured: bool,
    /// The names of the settings of the start that worked which the verifier made up.
    given: Vec<String>,
    /// These settings themselves, and the port that the app was asked to listen at, for a test that
    /// starts it elsewhere (see [`Self::launch`]).
    settings: Vec<RequiredEnv>,
    asked_port: u16,
    /// What the app was given after it did not start in any of the usual ways; `None` while those are
    /// tried.
    rounds: Option<start_rounds::Rounds>,
    /// The app's folder and the file that the finding is declared in, from the root.
    app_folder: std::path::PathBuf,
    entry: Option<std::path::PathBuf>,
    /// What the stdio bridge reported when no command started a server.
    bridge_report: RefCell<String>,
    /// `NODE_PATH` for the launched module when its dependencies are installed in a sibling
    /// application package that bundles it (see [`dependency_provider`]), pointing at that package's
    /// `node_modules` so the module's bare `require(...)` resolves — the same resolution the real app
    /// sets up for its bundled code. `None` when dependencies install in the launch directory itself.
    node_path: Option<String>,
    /// Whether the app uses Node's built-in `node:sqlite`, which requires the `--experimental-sqlite`
    /// runtime flag to load. When set, the flag is added to `NODE_OPTIONS` so the app's own database
    /// initialization succeeds honestly instead of throwing on an unavailable module — the flag is
    /// added only for apps that reference it, so it can never change the startup of an app that does
    /// not. Detected from the app's source (see [`uses_node_sqlite`]).
    node_sqlite: bool,
    /// Whether the launched entry is an Electron main-process module (see [`is_electron_main_process`]).
    /// Run directly with `node`, such a file throws because `require('electron')` returns the binary
    /// path rather than the main-process API, so `const { app } = require('electron')` is `undefined`
    /// and the app exits before its embedded HTTP server binds. When set, the Electron shim
    /// ([`ELECTRON_SHIM_JS`]) is preloaded through `NODE_OPTIONS`, supplying an inert main-process API
    /// so the app's own `whenReady` callback runs and the server listens — the same lifecycle Electron
    /// would drive, with nothing about the request path or the sink altered.
    electron_main: bool,
    /// When set, the synthetic per-request `X-Forwarded-For` (which de-buckets a per-IP rate limiter,
    /// see [`request_spec`]) is suppressed for the next requests. A genuine loopback request carries
    /// no forwarding header; an app that derives trust from the proxy chain (a loopback-only admin
    /// surface that treats any forwarding header as a remote proxy hop) would otherwise read the
    /// verifier's own loopback request as remote and refuse it before the sink. Toggled on only for a
    /// retry that represents the request's true loopback origin, never to grant access the request did
    /// not already have — a real remote attacker still presents a non-loopback socket.
    omit_forwarding: std::cell::Cell<bool>,
    /// Where driven requests come from (see [`Vantage`]); local except while a fix proof replays
    /// the exploit as another client.
    vantage: std::cell::Cell<Vantage>,
    /// During a [`Vantage::CrossOrigin`] replay: whether every response granted the foreign origin,
    /// so a page could read it.
    foreign_readable: std::cell::Cell<bool>,
    /// Host repo root, used to map startup stack frames under `/app` back to app source.
    root: std::path::PathBuf,
    /// Bare package names the entry module `require`s inside a `try`/`catch` — modules it is written
    /// to tolerate the absence of (an optional native/platform bridge injected only on-device). When
    /// the missing-module stub is engaged, these are *not* stubbed: the launch shim lets their
    /// `require` throw so the app's own `catch` fallback runs, exactly as off-platform. Substituting
    /// an inert function-stub instead would make the guarded value truthy and crash the very fallback
    /// it was meant to avoid (`path.join(getDataPath())` on a non-string). Collected by
    /// [`guarded_bare_requires`]; empty when there is no entry module or it guards nothing.
    guarded_modules: Vec<String>,
    /// The app's launch command as a JSON argv array (the image `CMD`). Kept so a retry that must
    /// first provision a runtime file (a TLS key/cert the app reads before it listens; see
    /// [`missing_tls_material`]) can wrap the launch in a shell that stages that file and then
    /// `exec`s this exact command.
    start_command: String,
    /// The first-run steps that apply the app's database schema before its server starts (see
    /// [`init_steps`]), as the launch wrapper runs them; `None` when it has none, and always for
    /// the local runtime, which runs in the user's own checkout.
    init: Option<String>,
    /// The folder whose packages are installed for the app, from the root.
    installed: std::path::PathBuf,
    /// Whether the app serves TLS: set when startup needed a self-signed key/cert pair provisioned
    /// so its `https`/`tls` server could bind. The driver then speaks HTTPS to it (see
    /// [`request_spec`]); it also falls back across protocols, so this is an ordering hint, not a
    /// security relaxation of the app.
    tls: bool,
    /// The app's own build step and the directory it runs in (inside the container for Docker, on
    /// disk for the local runtime), when preparing the app ran one: a source change only takes
    /// effect after it runs again (see [`Self::relaunch_with_files`]).
    rebuild: Option<(String, String)>,
    /// When the app runs the TypeScript compiler's output, the directory to compile in (inside the
    /// container for Docker, on disk for the local runtime): a changed TypeScript file is compiled
    /// with the project's own `tsc` rather than through the whole build script, whose other steps
    /// (a frontend bundle) may fail and leave the server's compiled code as it was.
    typescript: Option<TypescriptBuild>,
    /// How the local runtime last launched the app successfully, so it can be relaunched the same
    /// way with a changed file. `None` for Docker, which restarts its container instead.
    local_launch: Option<LocalLaunch>,
    /// Files the local runtime overwrote on disk to try a change, with their original content:
    /// restored by [`Self::restore_files`], and by teardown as a backstop.
    overwritten: Vec<(String, String)>,
    local_marker_port: Option<u16>,
    local_baseline_ports: Vec<u16>,
    /// Backing services the app declares a client for but the local runtime cannot provide (Redis
    /// without `redis-server` on PATH). The app is still launched without that service's connection
    /// settings — many apps treat a cache/queue as optional and fall back to in-process state when it
    /// is unconfigured — so a finding can be proved on the code path that does not need it. Because
    /// the environment is reduced, a negative result is never reported as `not-reproduced`: see
    /// [`qualify_reduced_environment`].
    unavailable_services: Vec<String>,
    /// `PATH` with the directories of backing-service binaries the local runtime provisioned
    /// (`mongod`, `mongosh`, `redis-server`) first, for the services it starts and the commands it
    /// runs against them. `None` when nothing was provisioned.
    service_path: Option<std::ffi::OsString>,
    torn_down: bool,
}

/// What the local runtime does with a declared Redis client: start a private `redis-server` when
/// one is installed or could be provisioned, otherwise launch without Redis and record the gap. A
/// declared client is not proof the app needs Redis to serve a request (it is often optional and
/// env-gated), so refusing to launch would skip findings whose path never touches it.
fn local_redis_plan(declared: bool, server_available: bool) -> (bool, Option<String>) {
    match (declared, server_available) {
        (true, true) => (true, None),
        (true, false) => (
            false,
            Some(
                "Redis (`redis-server` is not installed and could not be provisioned, so the app \
                 ran without Redis)"
                    .to_owned(),
            ),
        ),
        (false, _) => (false, None),
    }
}

/// Attach the services the sandbox could not provide to a launch failure, so a crash caused by
/// the missing service is not mistaken for an unrelated startup problem.
fn note_unavailable_services(error: String, unavailable: &[String]) -> String {
    if unavailable.is_empty() {
        error
    } else {
        format!("{error} (unavailable: {})", unavailable.join(", "))
    }
}

/// A run in a reduced environment (a declared backing service was unavailable) proves a finding
/// when it reproduces, because the proof is the app's own behavior. A negative result is
/// inconclusive, though: the vulnerable path may need the missing service. So it is reported as
/// skipped, with the reason, never as `not-reproduced`.
fn qualify_reduced_environment(outcome: Outcome, unavailable: &[String]) -> Outcome {
    match outcome {
        Outcome::NotReproduced { tried } if !unavailable.is_empty() => Outcome::Skipped {
            reason: format!(
                "not reproduced after {tried} request(s) in a reduced environment; unavailable: {}",
                unavailable.join(", ")
            ),
        },
        other => other,
    }
}

/// A negative verdict requires every request the verifier relied on to have reached its driver.
/// Transport failures are infrastructure uncertainty, never evidence that the vulnerability did
/// not reproduce. A positive proof or an already-explained skip is left unchanged.
fn qualify_driver_health(outcome: Outcome, errors: &[String], successes: usize) -> Outcome {
    match outcome {
        Outcome::NotReproduced { .. } if !errors.is_empty() => Outcome::Skipped {
            reason: format!(
                "verification transport was inconclusive: {} request(s) failed after {successes} completed ({})",
                errors.len(),
                errors.join("; ")
            ),
        },
        other => other,
    }
}

/// Filesystem fixtures a container launch stages ahead of the app's own command on a retry: TLS
/// key/cert material, Firebase service-account JSON, and committed runtime-config copies. Grouping
/// them keeps the launch call signature small as more startup preconditions are reproduced.
struct StartupStaging<'a> {
    cert_files: &'a [(String, bool)],
    cred_files: &'a [String],
    config_files: &'a [ConfigStage],
    /// What the rounds gave (see [`start_rounds`]); empty for an app that starts in a usual way.
    given: &'a start_rounds::Given,
}

/// The settings a successful local launch ended up with (see `boot_local`'s retries).
#[derive(Clone)]
struct LocalLaunch {
    env: Vec<RequiredEnv>,
    stub_missing_modules: bool,
    mongodb_callback_promises: bool,
    next_development: bool,
    scratch_dirs: Vec<String>,
}

enum Runtime {
    Docker,
    Local {
        /// Root of the disposable checkout being verified. This can be wider than `app_root`
        /// when the runnable package lives in a workspace subdirectory but resolves startup
        /// fixtures (for example TLS material) relative to the checkout root.
        checkout_root: Box<std::path::PathBuf>,
        app_root: std::path::PathBuf,
        /// Package root whose dependency tree backs `app_root`. Kept separately for workspaces,
        /// where a startup crash can name a native addon installed at the repository root.
        install_root: Box<std::path::PathBuf>,
        log: std::path::PathBuf,
        command: Vec<String>,
        process: Box<RefCell<Option<Child>>>,
        services: Box<RefCell<Vec<Child>>>,
        service_dirs: Vec<std::path::PathBuf>,
        marker_log: std::path::PathBuf,
        created_files: Vec<std::path::PathBuf>,
        /// Private home presented to the application. Frameworks and CLIs commonly persist state
        /// under `os.homedir()`; verification must never write that state into the operator's real
        /// account.
        home_dir: Box<std::path::PathBuf>,
        /// A verifier-provisioned runtime directory (the package's declared Bun release, see
        /// [`provision_local_bun`]) put first on the application's `PATH`. `None` when the app
        /// needs nothing beyond the host tools.
        tool_dir: Box<Option<std::path::PathBuf>>,
        /// Serializes the fixed `/tmp/jss-*` helper namespace across scanner processes. The OS
        /// releases this lock even when a scan is interrupted, allowing the next run to recover
        /// fixtures recorded in the ownership manifest without touching unrelated files.
        _fixture_lock: File,
    },
}

impl Session {
    /// Builds the image from `root` and starts the app and marker service, or returns why it
    /// could not (no start script, build failure, app never listened). The caller turns an `Err`
    /// here into a skip reason for every drivable finding.
    #[cfg(test)]
    pub fn start(root: &std::path::Path) -> Result<Self, String> {
        Self::start_in(root, std::path::Path::new(""), None, &[], None)
    }

    /// Like [`Self::start`], but launches the package at `app` (relative to `root`, as chosen by
    /// [`app_dir`]) while the whole repo stays in the image, so the app can still import files
    /// outside its own directory. `entry_file` (relative to `root`) is the finding's own source
    /// file, used as the launch target when the app has no launchable manifest but the file is a
    /// self-contained server. `gating_sources` are the source texts of the sink's own module and the
    /// modules it imports: any external-service credential they read by name (a GitHub/API token the
    /// handler requires before it shells out) is reproduced as a configured deployment value so the
    /// sink's credential-gated branch is active (see [`credential_env`]). `launch`, an exec-form
    /// command (a JSON array), runs in place of the start command the manifest and the finding's
    /// file would give: how an MCP server that speaks only stdio is served, by the bridge that
    /// starts it (see [`super::stdio`]).
    pub fn start_in(
        root: &std::path::Path,
        app_path: &std::path::Path,
        entry_file: Option<&std::path::Path>,
        gating_sources: &[String],
        launch: Option<&str>,
    ) -> Result<Self, String> {
        if local_runtime_requested() {
            return Self::start_local(root, app_path, entry_file, gating_sources, launch);
        }
        // An app is launched on the Node its repository pins (a native addon built for that ABI, an
        // API since removed or only since added), as its own deployment runs it; on the default
        // runtime when it pins none.
        let app_root = root.join(app_path);
        let install_root = root.join(install_path(root, app_path));
        let pinned = repo_node_image(root, &app_root, &install_root);
        let first = Self::start_on(
            root,
            app_path,
            entry_file,
            gating_sources,
            pinned.as_deref(),
            launch,
            &mut None,
        );
        let Err(err) = first else {
            return first;
        };
        if let Some(stopped) = super::startup::stop(&err) {
            return Err(stopped);
        }
        let err = match Self::retry_with_start_script(
            root,
            app_path,
            entry_file,
            gating_sources,
            pinned.as_deref(),
            launch,
            &err,
        ) {
            Some(Ok(session)) => return Ok(session),
            Some(Err(message)) => message,
            None => err,
        };
        // A pin can be stale (a version file the project stopped updating), so a launch that failed
        // on the pinned runtime is tried once more on the default one.
        let Some(image) = pinned else {
            return Err(err);
        };
        if let Some(stopped) = super::startup::stop(&err) {
            return Err(stopped);
        }
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] launch failed on the repository's {image}; retrying on the default Node"
            );
        }
        Self::start_on(
            root,
            app_path,
            entry_file,
            gating_sources,
            None,
            launch,
            &mut None,
        )
        .map_err(|retry| {
            if retry == err {
                err
            } else {
                format!("{err}\n(on the default Node as well: {retry})")
            }
        })
    }

    /// After a failed launch of the finding's own file run in place (`node server/app.mjs`, chosen
    /// because the file constructs a listener and calls `.listen`), the project's own start script:
    /// the app package's, or the repository root's when the file's directory has no package. Such a
    /// file often only exports its server (the `listen` sits in a function the project's CLI calls,
    /// or it initializes state and returns), so it exits without listening while
    /// `"start": "node server/cli.mjs"` would serve it. `None` when no retry applies: a host shim
    /// launch (chosen because the manifest cannot serve the route), a manifest that would run the
    /// same command, or a front-end manifest (its dev server would answer on an unrelated port).
    /// The dependencies install in the same place, so the rebuild reuses the cached install layer.
    fn retry_with_start_script(
        root: &std::path::Path,
        app_path: &std::path::Path,
        entry_file: Option<&std::path::Path>,
        gating_sources: &[String],
        node_image: Option<&str>,
        launch: Option<&str>,
        err: &str,
    ) -> Option<Result<Self, String>> {
        if launch.is_some() {
            return None;
        }
        let retry_path = start_script_retry(root, app_path, entry_file)?;
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] launch of the finding's file failed; retrying with the start script of \
                 `{}`",
                if retry_path.as_os_str().is_empty() {
                    ".".to_owned()
                } else {
                    retry_path.display().to_string()
                }
            );
        }
        Some(
            Self::start_on(
                root,
                &retry_path,
                None,
                gating_sources,
                node_image,
                None,
                &mut None,
            )
            .map_err(|retry| {
                if retry == err {
                    err.to_owned()
                } else {
                    format!("{err}\n(with the project's start script as well: {retry})")
                }
            }),
        )
    }

    /// One Docker launch of the app, on `node_image` when given (the repository's pinned runtime,
    /// see [`repo_node_image`]) or else the image [`base_image`] chooses. With `rounds`, the app gets
    /// what they gave it so far, and more while it is started again (see [`start_rounds`]).
    ///
    /// The image has the markers of all findings of the run. An app that did not start, and speaks of a
    /// file with a marker, is started once more without.
    fn start_on(
        root: &std::path::Path,
        app_path: &std::path::Path,
        entry_file: Option<&std::path::Path>,
        gating_sources: &[String],
        node_image: Option<&str>,
        launch: Option<&str>,
        rounds: &mut Option<start_rounds::Rounds>,
    ) -> Result<Self, String> {
        loop {
            let (marks, begun) = (marks::of_this_run(root), rounds.clone());
            let started = Self::start_with(
                marks.clone(),
                root,
                app_path,
                entry_file,
                gating_sources,
                node_image,
                launch,
                rounds,
            );
            match (&started, marks) {
                (Err((_, said)), Some(marks)) if marks.may_be_at_fault(said) => *rounds = begun,
                _ => return started.map_err(|(error, _)| error),
            }
        }
    }

    /// One launch for [`Self::start_on`]. The error, and with it all that was said of the reason.
    #[allow(clippy::too_many_arguments)]
    fn start_with(
        marks: Option<std::rc::Rc<marks::Marks>>,
        root: &std::path::Path,
        app_path: &std::path::Path,
        entry_file: Option<&std::path::Path>,
        gating_sources: &[String],
        node_image: Option<&str>,
        launch: Option<&str>,
        rounds: &mut Option<start_rounds::Rounds>,
    ) -> Result<Self, (String, String)> {
        let unsaid = |error: String| (error, String::new());
        let id = run_id();
        let canary = Canary::new(format!("{id}{}", short_rand()))
            .with_callback_host(configured_callback_host().map_err(unsaid)?)
            .with_marker_host(Some(payload::MARKER_HOST.to_owned()));
        let tag = format!("jsspector-verify:{id}");
        let network = format!("jss-verify-net-{id}");
        let benign_network = benign_network(&id);
        let app = format!("{}{id}", runtime::APP_CONTAINER);
        let marker = format!("jss-verify-marker-{id}");
        let port = 3000;

        let app_root = root.join(app_path);
        let given = rounds
            .as_ref()
            .map(|rounds| rounds.given.clone())
            .unwrap_or_default();
        // The packages whose manifests say what the app needs beside it: its own, and those of its
        // workspace once it is built with them.
        let packages = given.packages(root, app_path);
        let any = |service: fn(&std::path::Path) -> bool| {
            service(&app_root) || packages.iter().any(|package| service(package))
        };
        let db = (any(db_service) || given.has("mongo")).then(|| format!("jss-verify-db-{id}"));
        let db_env = if db.is_some() {
            db_connection_env()
        } else {
            Vec::new()
        };
        let redis =
            (any(redis_service) || given.has("redis")).then(|| format!("jss-verify-redis-{id}"));
        let redis_env = if redis.is_some() {
            redis_connection_env()
        } else {
            Vec::new()
        };
        // The SQL databases the app needs (its Compose file, else its drivers) and how it finds them.
        let services = given.databases(
            super::services::plan(root, &app_root, db.is_some()),
            root,
            &app_root,
            &packages,
            db.is_some(),
        );
        let at_hand = |image: &str| {
            let present = docker(&["image", "ls", "--format", "{{.Repository}}:{{.Tag}}"])
                .unwrap_or_default();
            // Those that another daemon of this computer lends to this one (`JSS_VERIFY_IMAGES`: a
            // file with their names) come without the line as well.
            let lent = std::env::var_os("JSS_VERIFY_IMAGES")
                .and_then(|file| std::fs::read_to_string(file).ok())
                .unwrap_or_default();
            let present: Vec<String> = present
                .lines()
                .chain(lent.lines())
                .map(str::to_owned)
                .collect();
            super::services::image_at_hand(image, &present)
        };
        let sql: Vec<(String, super::services::SqlSidecar)> = services
            .sql
            .iter()
            .enumerate()
            .map(|(index, sidecar)| {
                let mut sidecar = sidecar.clone();
                sidecar.image = at_hand(&sidecar.image);
                (format!("jss-verify-sql{index}-{id}"), sidecar)
            })
            .collect();
        let mongo_aliases = [
            services.mongo_aliases.clone(),
            given.aliases("mongo", &DB_ALIASES),
        ]
        .concat();
        let mongo_image = services.mongo_image.as_deref().map(at_hand);
        let service_env = services.app_env.clone();
        let entry_rel = entry_file.and_then(|file| file.strip_prefix(app_path).ok());
        let start_command = match launch {
            Some(command) => command.to_owned(),
            None => start_command(&app_root, entry_rel)
                .ok_or_else(|| "no launchable script or `main` file in package.json".to_owned())
                .map_err(unsaid)?,
        };
        let start_command = given.with_arguments(start_command);
        let workdir = container_dir(app_path)
            .ok_or_else(|| format!("unsupported app directory `{}`", app_path.display()))
            .map_err(unsaid)?;
        // Install dependencies where they are declared: the nearest manifest ancestor of the launch
        // directory. A standalone server launched from a manifest-less subdirectory draws its
        // dependencies from an ancestor package, so installing in the launch directory alone would
        // leave `require(...)` unresolved.
        let mut install_rel = install_path(root, app_path);
        // A shared route/server module whose own tree declares none of the packages it imports draws
        // its dependencies from a sibling application package that bundles it at build time (an
        // Electron desktop app, an embedded mobile backend) rather than from an ancestor manifest.
        // Install from that package and expose its `node_modules` through NODE_PATH — the same
        // resolution the real app wires up for its bundled code — or `require(...)` in the mounted
        // module stays unresolved and the app exits before it listens.
        let node_path = entry_file
            .and_then(|module| dependency_provider(root, &install_rel, module))
            .and_then(|provider| {
                let modules = format!("{}/node_modules", container_dir(&provider)?);
                install_rel = provider;
                Some(modules)
            });
        let install_root = root.join(&install_rel);
        let install_workdir = container_dir(&install_rel)
            .ok_or_else(|| format!("unsupported install directory `{}`", install_rel.display()))
            .map_err(unsaid)?;

        let build_env: Vec<(String, String)> = db_env
            .iter()
            .chain(redis_env.iter())
            .chain(service_env.iter())
            .cloned()
            .collect();
        // The same build step `build_image` bakes into the image, kept so a source change copied
        // into the running container can be built again before the app restarts.
        let rebuild = (!start_command.contains("/jss-azure-func-host")
            && !start_command.contains("/jss-worker-host"))
        .then(|| {
            std::fs::read_to_string(app_root.join("package.json"))
                .ok()
                .and_then(|manifest| build_script(&manifest, &app_root))
        })
        .flatten()
        .map(|script| {
            (
                workdir.clone(),
                build_command(package_manager(&install_root), script),
            )
        });
        let rebuild = given.rebuild(root, app_path).or(rebuild);
        let image = CleanImage {
            root: root.to_path_buf(),
            app: app_path.to_path_buf(),
            app_root: app_root.clone(),
            install_root: install_root.clone(),
            install_workdir: install_workdir.clone(),
            workdir: workdir.clone(),
            start_command: start_command.clone(),
            port,
            build_env,
            node_image: node_image.map(str::to_owned),
            given: given.clone(),
            tag: format!("{tag}-clean"),
            built: std::cell::OnceCell::new(),
        };
        let steps = marks.as_ref().map(|marks| marks.steps());
        let steps = steps.unwrap_or_default();
        image.build(&tag, &steps).map_err(|error| {
            let said = marks::made_the_image_fail(&error).then_some("__jsspectorRecordSink");
            (error, said.unwrap_or_default().to_owned())
        })?;
        let clean_image = marks.is_some().then_some(image);

        // An internal network: DNS between its members, no route to the internet.
        create_private_network(&network).map_err(unsaid)?;
        if let Err(error) = docker(&[
            "network",
            "create",
            "--internal",
            "--subnet",
            &benign_network.subnet,
            &benign_network.name,
        ]) {
            let _ = docker(&["network", "rm", &network]);
            return Err(unsaid(format!(
                "could not create the isolated public-control network: {error}"
            )));
        }

        // An app that drops root at startup needs a matching runtime user and the uid/gid/port
        // variables its deployment supplies; discover them from its own source so the privilege drop
        // runs honestly in the sandbox instead of crashing on an unset/undroppable id.
        let (run_as, mut base_env) = match privilege_drop_fixture(&app_root, port) {
            Some(fixture) => (Some(fixture.run_as), fixture.env),
            None => (None, Vec::new()),
        };
        if let Some(profile) = repository_verification_env(&app_root) {
            base_env.push(profile);
        }
        // A sink reached only when the deployment has configured an external-service credential (a
        // GitHub/API token the handler requires before it shells out) is a configuration precondition,
        // not input neutralization: reproduce it honestly by setting that credential to a strong
        // random filler, so the credential-gated branch is live. A random value can only enable a
        // "credential configured" path, never match a real secret or relax an authentication check.
        for cred in credential_env(gating_sources) {
            if base_env.iter().all(|existing| existing.name != cred.name) {
                base_env.push(cred);
            }
        }
        for cfg in config_source_env(gating_sources) {
            if base_env.iter().all(|existing| existing.name != cfg.name) {
                base_env.push(cfg);
            }
        }
        let guarded_modules = guarded_modules(root, entry_file, gating_sources);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] launch plan app={} command={} env={:?} guarded-modules={guarded_modules:?}",
                app_path.display(),
                start_command,
                base_env
                    .iter()
                    .map(|item| (&item.name, &item.value))
                    .collect::<Vec<_>>()
            );
        }

        let mongo_databases = if db.is_some() {
            mongo_database_names(&app_root)
        } else {
            Default::default()
        };
        let mut session = Self {
            runtime: Runtime::Docker,
            tag,
            network,
            benign_network: Some(benign_network),
            app,
            marker,
            db,
            db_env,
            redis,
            redis_env,
            sql,
            mongo_aliases,
            mongo_image,
            mongo_databases,
            mongo_shell: std::cell::Cell::new(None),
            service_env,
            canary,
            port,
            nonce: 0,
            run_as,
            base_env,
            gate_configured: false,
            given: Vec::new(),
            settings: Vec::new(),
            asked_port: port,
            rounds: rounds.take(),
            app_folder: app_path.to_path_buf(),
            entry: entry_file.map(std::path::Path::to_path_buf),
            bridge_report: RefCell::default(),
            node_path,
            node_sqlite: uses_node_sqlite(root, &app_root),
            electron_main: entry_file
                .is_some_and(|entry| is_electron_main_process(&root.join(entry))),
            omit_forwarding: std::cell::Cell::new(false),
            vantage: std::cell::Cell::new(Vantage::Local),
            foreign_readable: std::cell::Cell::new(true),
            root: root.to_path_buf(),
            guarded_modules,
            start_command: start_command.clone(),
            init: init_steps::init_fragment(
                &init_steps::init_steps(&app_root, package_manager(&install_root))
                    .into_iter()
                    .chain(given.steps(root, &packages))
                    .collect::<Vec<_>>(),
                &install_workdir,
            ),
            installed: given.installed(root, app_path).unwrap_or(install_rel),
            tls: false,
            rebuild,
            typescript: typescript_build(&app_root).map(|no_emit_on_error| TypescriptBuild {
                workdir: workdir.clone(),
                no_emit_on_error,
            }),
            local_launch: None,
            overwritten: Vec::new(),
            local_marker_port: None,
            local_baseline_ports: Vec::new(),
            unavailable_services: Vec::new(),
            service_path: None,
            torn_down: false,
            xss_browser: None,
            page_browser: page_browser::wanted(),
            socket_unacked: RefCell::new(std::collections::BTreeSet::new()),
            mcp_discovery: RefCell::new(std::collections::BTreeMap::new()),
            mcp_endpoint: RefCell::new(None),
            mcp_resolved: RefCell::new(None),
            attempt_budget: std::cell::Cell::new(None),
            started_again: std::cell::Cell::new(0),
            sink_binding: None,
            marks,
            marker_of_the_image: false,
            clean_image,
            built_by_image: false,
            identity: format!(
                "{} {}",
                root.display(),
                launch_identity(root, app_path, entry_file, gating_sources, launch)
            ),
            last_sink_hit: std::cell::Cell::new(false),
            without_a_hit: std::cell::Cell::default(),
            own_page: RefCell::default(),
            sources: std::cell::OnceCell::new(),
            ways: RefCell::new(ways_in::WaysIn::default()),
            routes: RefCell::default(),
            records: RefCell::default(),
            proof_sink_hit: std::cell::Cell::new(false),
            unbound_effect: std::cell::Cell::new(false),
            last_verified_attempt: RefCell::new(None),
            slow_timings: std::cell::Cell::new(None),
            persisted_evidence: RefCell::new(None),
            last_verified_read_oracle: RefCell::new(None),
            last_verified_sql: RefCell::new(None),
            sql_serial: std::cell::Cell::new(0),
            named_inputs: Vec::new(),
            last_look: RefCell::new(Vec::new()),
            command_quote: RefCell::default(),
            wall: RefCell::default(),
            probe_setup: RefCell::new(Vec::new()),
            driver_errors: RefCell::new(Vec::new()),
            driver_successes: std::cell::Cell::new(0),
            mcp_calls: RefCell::new(McpCalls::default()),
            stdio_bridge: launch.is_some_and(is_bridge_command),
            mcp_stdio: RefCell::new(None),
        };
        let booted = session.boot();
        rounds.clone_from(&session.rounds);
        if let Err(err) = booted {
            // The app may miss what a build did not make: its output says why.
            let built = session.marks.as_ref().and_then(|_| session.build_log());
            session.teardown();
            let said = format!("{err}\n{}", built.unwrap_or_default());
            return Err((err, said));
        }
        if let Some(log) = session.build_broken_by_a_mark() {
            session.teardown();
            return Err(("a marker of this verifier broke the build".to_owned(), log));
        }
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] launched app={} command={} port={} logs[{}]",
                app_path.display(),
                start_command,
                session.port,
                session.tail_logs(&session.app)
            );
        }
        Ok(session)
    }

    fn start_local(
        root: &std::path::Path,
        app_path: &std::path::Path,
        entry_file: Option<&std::path::Path>,
        gating_sources: &[String],
        launch: Option<&str>,
    ) -> Result<Self, String> {
        let id = run_id();
        let callback_host = configured_callback_host()?;
        let local_marker_port = Some(available_local_port()?);
        // Use the canonical hexadecimal spelling of loopback for the URL driven through the
        // application. Node resolves it to 127.0.0.1, while a verifier still exercises handlers
        // that reject only the literal `127.*` hostname before making the request. The marker
        // remains bound exclusively to loopback, so this never sends verification traffic outside
        // the disposable sandbox.
        let marker_host = local_marker_port.map(|port| format!("0x7f000001:{port}"));
        let canary = Canary::new(format!("{id}{}", short_rand()))
            .with_callback_host(callback_host)
            .with_marker_host(marker_host);
        let app_root = root.join(app_path);
        let app_needs_db = db_service(&app_root);
        let mongo_installed = command_available("mongod") && command_available("mongosh");
        let ephemeral_db_command = (!mongo_installed)
            .then(|| local_ephemeral_mongo_next_launch(&app_root))
            .flatten();
        let manages_ephemeral_db = app_needs_db && ephemeral_db_command.is_some();
        // A backing service the app needs but the host lacks is provisioned now, for this app only:
        // a repository without a database client never pays for one. A service that cannot be
        // provisioned leaves the app launchable without it, and is recorded so a negative result
        // is not reported as `not-reproduced` (see [`qualify_reduced_environment`]).
        let mut unavailable_services: Vec<String> = Vec::new();
        let mut service_tools: Vec<std::path::PathBuf> = Vec::new();
        let has_local_mongo = mongo_installed
            || (app_needs_db
                && !manages_ephemeral_db
                && match provision_local_mongo() {
                    Ok(bin) => {
                        service_tools.push(bin);
                        true
                    }
                    Err(error) => {
                        eprintln!("jsspector: MongoDB could not be provisioned: {error}");
                        unavailable_services.push(
                            "MongoDB (`mongod` is not installed and could not be provisioned, so \
                             the app ran without a database)"
                                .to_owned(),
                        );
                        false
                    }
                });
        let needs_db = app_needs_db && !manages_ephemeral_db && has_local_mongo;
        let declares_redis = redis_service(&app_root);
        let redis_available = declares_redis
            && (command_available("redis-server")
                || match provision_local_redis() {
                    Ok(bin) => {
                        service_tools.push(bin);
                        true
                    }
                    Err(error) => {
                        eprintln!("jsspector: Redis could not be provisioned: {error}");
                        false
                    }
                });
        let (needs_redis, missing_redis) = local_redis_plan(declares_redis, redis_available);
        unavailable_services.extend(missing_redis);
        let service_path = (!service_tools.is_empty()).then(|| path_with_tool_dirs(&service_tools));
        let entry_rel = entry_file.and_then(|file| file.strip_prefix(app_path).ok());
        // Install and build before choosing the launch command. A package whose start script names
        // generated output (`node dist/index.js`) must be evaluated after its `compile`/`build`
        // script has had a chance to create that output; otherwise a fresh checkout incorrectly
        // falls back to hosting one router module while a previously prepared checkout runs the real
        // application.
        let mut install_rel = install_path(root, app_path);
        let node_path = entry_file
            .and_then(|module| dependency_provider(root, &install_rel, module))
            .map(|provider| {
                install_rel = provider.clone();
                root.join(provider)
                    .join("node_modules")
                    .display()
                    .to_string()
            });
        let install_root = root.join(&install_rel);
        // A package written for Bun runs its own startup and scripts with Bun; provide that runtime
        // before installing, so its build and launch scripts execute as the project intends.
        let tool_dir = match provision_local_bun(&app_root)? {
            Some(dir) => Some(dir),
            None if install_root != app_root => provision_local_bun(&install_root)?,
            None => None,
        };
        let home_dir = std::env::temp_dir().join(format!("jsspector-home-{id}"));
        prepare_local_app(root, &install_root, tool_dir.as_deref(), &home_dir)?;
        // The same build step `prepare_local_app` ran, kept so a changed source file can be built
        // again before the app is relaunched with it.
        let local_rebuild = std::fs::read_to_string(install_root.join("package.json"))
            .ok()
            .and_then(|manifest| build_script(&manifest, &install_root))
            .map(|script| {
                (
                    install_root.display().to_string(),
                    build_command(package_manager(&install_root), script),
                )
            });
        let local_typescript =
            typescript_build(&app_root).map(|no_emit_on_error| TypescriptBuild {
                workdir: app_root.display().to_string(),
                no_emit_on_error,
            });
        // An install may have to fall back to `--ignore-scripts` when an unrelated lifecycle step
        // fails (for example a frontend build), leaving the backend `start` target absent. If this
        // package itself declares that its start target is TypeScript output, compile that output
        // directly with its own local compiler. Accept a nonzero compiler exit only when it emitted
        // the exact target anyway, matching TypeScript's `noEmitOnError: false` behavior.
        if local_typescript.is_some() && missing_node_start_target(&app_root) {
            let compiled =
                run_local_setup(&app_root, TSC_COMMAND, tool_dir.as_deref(), &home_dir, None);
            if missing_node_start_target(&app_root) {
                compiled?;
                return Err(
                    "the TypeScript build completed without creating the declared start target"
                        .to_owned(),
                );
            }
        }
        let start_command = if let Some(command) = launch {
            command.to_owned()
        } else if let Some(command) = ephemeral_db_command {
            command
        } else if app_needs_db
            && !has_local_mongo
            && let Some(file) = entry_rel
                .and_then(|path| path.to_str())
                .and_then(|path| package_file(&app_root, path))
            && is_express_factory_module(&app_root.join(&file))
        {
            // Some applications make their production bootstrap wait for MongoDB before opening
            // the HTTP listener, even though the route under test is independent of the database.
            // Mount an exported Express factory through the existing host in that situation. This
            // executes the application's real middleware, route and sink without inventing a DB or
            // changing repository code.
            express_host_command(&file)
        } else {
            start_command(&app_root, entry_rel)
                .ok_or_else(|| "no launchable script or `main` file in package.json".to_owned())?
        };
        let mut local_command: Vec<String> = serde_json::from_str(&start_command)
            .map_err(|error| format!("invalid generated start command: {error}"))?;
        if local_command.is_empty() {
            return Err("generated start command is empty".to_owned());
        }
        for argument in &mut local_command {
            *argument = localize_helper_paths(argument);
        }
        let fixture_lock = acquire_local_fixture_lock()?;
        let created_files = plant_local_files(&canary)?;
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] local fixtures planted count={} canary={} exists={}",
                created_files.len(),
                canary.planted_file(),
                std::path::Path::new(&canary.planted_file()).is_file(),
            );
        }
        let log = std::env::temp_dir().join(format!("jsspector-verify-{id}.log"));
        let marker_log = std::env::temp_dir().join(format!("jsspector-marker-{id}.log"));
        let mut service_dirs = Vec::new();
        if needs_db {
            service_dirs.push(std::env::temp_dir().join(format!("jsspector-mongo-{id}")));
        }
        if needs_redis {
            service_dirs.push(std::env::temp_dir().join(format!("jsspector-redis-{id}")));
        }
        service_dirs.push(home_dir.clone());
        // Every local launch receives a private free port through `PORT`. Applications that hard-code
        // their listener are still discovered by the readiness probe, while platform-host shims and
        // ordinary `process.env.PORT` servers cannot collide with an orphan from an interrupted scan.
        let port = available_local_port()?;
        let (run_as, mut base_env) = match local_privilege_drop_fixture(&app_root, port) {
            Some(fixture) => (Some(fixture.run_as), fixture.env),
            None => (None, Vec::new()),
        };
        if let Some(profile) = repository_verification_env(&app_root) {
            base_env.push(profile);
        }
        for cred in credential_env(gating_sources) {
            if base_env.iter().all(|existing| existing.name != cred.name) {
                base_env.push(cred);
            }
        }
        for cfg in config_source_env(gating_sources) {
            if base_env.iter().all(|existing| existing.name != cfg.name) {
                base_env.push(cfg);
            }
        }
        let guarded_modules = guarded_modules(root, entry_file, gating_sources);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] local launch plan app={} command={} env={:?} db={} redis={} guarded-modules={guarded_modules:?}",
                app_path.display(),
                start_command,
                base_env
                    .iter()
                    .map(|item| (&item.name, &item.value))
                    .collect::<Vec<_>>(),
                needs_db,
                needs_redis,
            );
        }
        let mut session = Self {
            runtime: Runtime::Local {
                checkout_root: Box::new(root.to_path_buf()),
                app_root,
                install_root: Box::new(install_root),
                log,
                command: local_command,
                process: Box::new(RefCell::new(None)),
                services: Box::new(RefCell::new(Vec::new())),
                service_dirs,
                marker_log,
                created_files,
                home_dir: Box::new(home_dir),
                tool_dir: Box::new(tool_dir),
                _fixture_lock: fixture_lock,
            },
            tag: String::new(),
            network: String::new(),
            benign_network: None,
            app: format!("jss-local-app-{id}"),
            marker: String::new(),
            db: needs_db.then(|| "local-mongo".to_owned()),
            db_env: needs_db.then(local_db_connection_env).unwrap_or_default(),
            redis: needs_redis.then(|| "local-redis".to_owned()),
            redis_env: needs_redis
                .then(local_redis_connection_env)
                .unwrap_or_default(),
            sql: Vec::new(),
            mongo_aliases: Vec::new(),
            mongo_image: None,
            mongo_databases: if needs_db {
                mongo_database_names(&root.join(app_path))
            } else {
                Default::default()
            },
            mongo_shell: std::cell::Cell::new(None),
            service_env: Vec::new(),
            canary,
            port,
            nonce: 0,
            run_as,
            base_env,
            gate_configured: false,
            given: Vec::new(),
            settings: Vec::new(),
            asked_port: port,
            rounds: None,
            app_folder: app_path.to_path_buf(),
            entry: entry_file.map(std::path::Path::to_path_buf),
            bridge_report: RefCell::default(),
            node_path,
            node_sqlite: uses_node_sqlite(root, &root.join(app_path)),
            electron_main: entry_file
                .is_some_and(|entry| is_electron_main_process(&root.join(entry))),
            omit_forwarding: std::cell::Cell::new(false),
            vantage: std::cell::Cell::new(Vantage::Local),
            foreign_readable: std::cell::Cell::new(true),
            root: root.to_path_buf(),
            guarded_modules,
            start_command: start_command.clone(),
            init: None,
            installed: install_rel,
            tls: false,
            rebuild: local_rebuild,
            typescript: local_typescript,
            local_launch: None,
            overwritten: Vec::new(),
            local_marker_port,
            local_baseline_ports: Vec::new(),
            unavailable_services,
            service_path,
            torn_down: false,
            xss_browser: None,
            page_browser: None,
            socket_unacked: RefCell::new(std::collections::BTreeSet::new()),
            mcp_discovery: RefCell::new(std::collections::BTreeMap::new()),
            mcp_endpoint: RefCell::new(None),
            mcp_resolved: RefCell::new(None),
            attempt_budget: std::cell::Cell::new(None),
            started_again: std::cell::Cell::new(0),
            sink_binding: None,
            marks: None,
            marker_of_the_image: false,
            clean_image: None,
            built_by_image: false,
            identity: format!(
                "{} {}",
                root.display(),
                launch_identity(root, app_path, entry_file, gating_sources, launch)
            ),
            last_sink_hit: std::cell::Cell::new(false),
            without_a_hit: std::cell::Cell::default(),
            own_page: RefCell::default(),
            sources: std::cell::OnceCell::new(),
            ways: RefCell::new(ways_in::WaysIn::default()),
            routes: RefCell::default(),
            records: RefCell::default(),
            proof_sink_hit: std::cell::Cell::new(false),
            unbound_effect: std::cell::Cell::new(false),
            last_verified_attempt: RefCell::new(None),
            slow_timings: std::cell::Cell::new(None),
            persisted_evidence: RefCell::new(None),
            last_verified_read_oracle: RefCell::new(None),
            last_verified_sql: RefCell::new(None),
            sql_serial: std::cell::Cell::new(0),
            named_inputs: Vec::new(),
            last_look: RefCell::new(Vec::new()),
            command_quote: RefCell::default(),
            wall: RefCell::default(),
            probe_setup: RefCell::new(Vec::new()),
            driver_errors: RefCell::new(Vec::new()),
            driver_successes: std::cell::Cell::new(0),
            mcp_calls: RefCell::new(McpCalls::default()),
            stdio_bridge: launch.is_some_and(is_bridge_command),
            mcp_stdio: RefCell::new(None),
        };
        session.start_local_services()?;
        session.local_baseline_ports = local_listening_ports();
        session
            .boot_local()
            .map_err(|error| note_unavailable_services(error, &session.unavailable_services))?;
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] local launched app={} command={} port={} logs[{}]",
                app_path.display(),
                start_command,
                session.port,
                session.tail_logs(&session.app)
            );
        }
        Ok(session)
    }

    fn start_local_services(&self) -> Result<(), String> {
        let Runtime::Local {
            services,
            service_dirs,
            marker_log,
            home_dir,
            ..
        } = &self.runtime
        else {
            return Err("local sidecars requested for a Docker session".to_owned());
        };
        if let Some(port) = self.local_marker_port {
            let log = std::fs::File::create(marker_log)
                .map_err(|error| format!("creating local marker log: {error}"))?;
            let stderr = log
                .try_clone()
                .map_err(|error| format!("opening local marker log: {error}"))?;
            let mut command = Command::new("node");
            isolate_local_command(&mut command, home_dir, None)?;
            let mut marker = command
                .arg("/tmp/jss-marker.js")
                .env("JSS_MARKER_PORT", port.to_string())
                .stdout(log)
                .stderr(stderr)
                .spawn()
                .map_err(|error| format!("starting local marker service: {error}"))?;
            wait_local_service(&mut marker, port, "marker")?;
            services.borrow_mut().push(marker);
        }
        let mut directory = service_dirs.iter();
        if self.db.is_some() {
            let dir = directory
                .next()
                .ok_or_else(|| "missing local MongoDB directory".to_owned())?;
            std::fs::create_dir_all(dir)
                .map_err(|error| format!("creating local MongoDB directory: {error}"))?;
            let log = std::fs::File::create(dir.join("mongod.log"))
                .map_err(|error| format!("creating local MongoDB log: {error}"))?;
            let stderr = log
                .try_clone()
                .map_err(|error| format!("opening local MongoDB log: {error}"))?;
            let mut command = Command::new("mongod");
            isolate_local_command(&mut command, home_dir, None)?;
            if let Some(path) = &self.service_path {
                command.env("PATH", path);
            }
            let mut child = command
                .args([
                    "--bind_ip",
                    "127.0.0.1",
                    "--port",
                    "27017",
                    "--nounixsocket",
                    "--quiet",
                ])
                .arg("--dbpath")
                .arg(dir)
                .stdout(log)
                .stderr(stderr)
                .spawn()
                .map_err(|error| format!("starting local MongoDB: {error}"))?;
            wait_local_service(&mut child, 27017, "MongoDB")?;
            services.borrow_mut().push(child);
        }
        if self.redis.is_some() {
            let dir = directory
                .next()
                .ok_or_else(|| "missing local Redis directory".to_owned())?;
            std::fs::create_dir_all(dir)
                .map_err(|error| format!("creating local Redis directory: {error}"))?;
            let log = std::fs::File::create(dir.join("redis.log"))
                .map_err(|error| format!("creating local Redis log: {error}"))?;
            let stderr = log
                .try_clone()
                .map_err(|error| format!("opening local Redis log: {error}"))?;
            let mut command = Command::new("redis-server");
            isolate_local_command(&mut command, home_dir, None)?;
            if let Some(path) = &self.service_path {
                command.env("PATH", path);
            }
            let mut child = command
                .args([
                    "--bind",
                    "127.0.0.1",
                    "--port",
                    "6379",
                    "--save",
                    "",
                    "--appendonly",
                    "no",
                ])
                .arg("--dir")
                .arg(dir)
                .stdout(log)
                .stderr(stderr)
                .spawn()
                .map_err(|error| format!("starting local Redis: {error}"))?;
            wait_local_service(&mut child, 6379, "Redis")?;
            services.borrow_mut().push(child);
        }
        Ok(())
    }

    /// The names of the settings that the verifier made up for the app to start.
    pub fn given(&self) -> &[String] {
        &self.given
    }

    fn boot_local(&mut self) -> Result<(), String> {
        let mut env = self.base_env.clone();
        let mut stub_missing_modules = false;
        let mut mongodb_callback_promises = false;
        let mut scratch_dirs = Vec::new();
        let mut cert_files: Vec<String> = Vec::new();
        let mut cred_files: Vec<String> = Vec::new();
        let mut dotenv_files: Vec<String> = Vec::new();
        let mut config_files: Vec<ConfigStage> = Vec::new();
        let mut generated_config_retry = false;
        let mut next_development_retry = false;
        let mut rebuilt_native_packages = std::collections::BTreeSet::new();
        let mut tried_settings: Vec<(String, String)> = Vec::new();
        for attempt in 1..=5 {
            self.run_local_app(
                &env,
                stub_missing_modules,
                mongodb_callback_promises,
                next_development_retry,
                &scratch_dirs,
            )?;
            let err = match self.wait_until_listening() {
                Ok(port) => {
                    self.port = port;
                    self.given = names_of(&env);
                    self.settings.clone_from(&env);
                    restore_local_read_canaries(&self.canary)?;
                    self.seed_db();
                    self.local_launch = Some(LocalLaunch {
                        env: env.clone(),
                        stub_missing_modules,
                        mongodb_callback_promises,
                        next_development: next_development_retry,
                        scratch_dirs: scratch_dirs.clone(),
                    });
                    return Ok(());
                }
                Err(error) => error,
            };
            let corrected_settings = settings::apply_rejected_settings(
                &mut env,
                &format!("{}\n{err}", self.long_tail_logs()),
                &self.root,
                &self.service_env_names(),
                &mut tried_settings,
            );
            let mut missing = Vec::new();
            for wanted in required_env(&err)
                .into_iter()
                .chain(config_env(&err, &self.root))
                .chain(helper_env(&err, &self.root))
            {
                if env.iter().all(|have| have.name != wanted.name)
                    && missing
                        .iter()
                        .all(|have: &RequiredEnv| have.name != wanted.name)
                {
                    missing.push(wanted);
                }
            }
            let enable_module_stub = !stub_missing_modules && missing_bare_module(&err);
            let enable_mongodb_callback_promises =
                !mongodb_callback_promises && missing_mongodb_collection_promise(&err);
            let new_dir = missing_write_dir(&err).filter(|dir| !scratch_dirs.contains(dir));
            let new_cert = missing_tls_material(&err)
                .filter(|(path, _)| !cert_files.iter().any(|have| have == path));
            let new_dotenv = missing_dotenv_file(&err)
                .filter(|path| !dotenv_files.iter().any(|have| have == path));
            let new_cred = missing_service_account_json(&err, &self.root)
                .filter(|path| !cred_files.iter().any(|have| have == path));
            let new_config = missing_config_file_local(&err)
                .filter(|stage| config_files.iter().all(|have| have.target != stage.target));
            let retry_generated_config = !generated_config_retry && generated_startup_config(&err);
            let next_development_available = match &self.runtime {
                Runtime::Local { app_root, .. } => {
                    next_development_command(app_root, self.port).is_some()
                }
                Runtime::Docker => false,
            };
            let retry_next_development = !next_development_retry
                && missing_next_production_build(&err)
                && next_development_available;
            let rebuild_native_package = missing_native_package(&err).filter(|package| {
                !rebuilt_native_packages.contains(package)
                    && matches!(&self.runtime, Runtime::Local { .. })
            });
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                eprintln!(
                    "[verify] local startup attempt {attempt} failed; retry mongodb-collections={} module-stub={} generated-config={} next-dev={} native-package={:?}",
                    enable_mongodb_callback_promises,
                    enable_module_stub,
                    retry_generated_config,
                    retry_next_development,
                    rebuild_native_package,
                );
            }
            if missing.is_empty()
                && !enable_module_stub
                && !enable_mongodb_callback_promises
                && new_dir.is_none()
                && new_cert.is_none()
                && new_cred.is_none()
                && new_dotenv.is_none()
                && new_config.is_none()
                && !retry_generated_config
                && !retry_next_development
                && rebuild_native_package.is_none()
                && !corrected_settings
            {
                return Err(err);
            }
            if let Some(stopped) = super::startup::stop(&err) {
                return Err(stopped);
            }
            if let Some(package) = rebuild_native_package {
                let Runtime::Local {
                    install_root,
                    tool_dir,
                    home_dir,
                    ..
                } = &self.runtime
                else {
                    unreachable!("native rebuild is local-only")
                };
                rebuild_local_native_package(
                    install_root,
                    &package,
                    tool_dir.as_deref(),
                    home_dir,
                )?;
                rebuilt_native_packages.insert(package);
            }
            env.extend(missing);
            stub_missing_modules |= enable_module_stub;
            mongodb_callback_promises |= enable_mongodb_callback_promises;
            generated_config_retry |= retry_generated_config;
            next_development_retry |= retry_next_development;
            if let Some(dir) = new_dir {
                scratch_dirs.push(dir);
            }
            if let Some((path, is_key)) = new_cert {
                self.stage_local_tls_file(&path, is_key)?;
                cert_files.push(path);
                self.tls = true;
            }
            if let Some(path) = new_dotenv {
                self.stage_local_dotenv_file(&path)?;
                dotenv_files.push(path);
            }
            if let Some(path) = new_cred {
                self.stage_local_checkout_file(
                    &path,
                    SERVICE_ACCOUNT_JSON.as_bytes(),
                    "service-account credential",
                )?;
                cred_files.push(path);
            }
            if let Some(config) = new_config {
                self.stage_local_config_file(&config)?;
                config_files.push(config);
            }
        }
        Err("the app still could not start after five launch attempts".to_owned())
    }

    /// Copies the deployment's own committed config template to the path its loader read, inside the
    /// disposable local checkout (see [`missing_config_file_local`]). Reproduces the first-run step a
    /// deployment's entrypoint performs; never invents configuration, and never overwrites a config
    /// the checkout already shipped.
    fn stage_local_config_file(&mut self, config: &ConfigStage) -> Result<(), String> {
        if std::path::Path::new(&config.target).exists() {
            return Ok(());
        }
        let contents = std::fs::read(&config.template)
            .map_err(|error| format!("reading config template {}: {error}", config.template))?;
        self.stage_local_checkout_file(&config.target, &contents, "runtime configuration")
    }

    /// Stages the verifier's throwaway matching TLS pair only at a path inside the disposable local
    /// checkout. This mirrors the container retry without ever writing elsewhere on the host.
    fn stage_local_tls_file(&mut self, path: &str, is_key: bool) -> Result<(), String> {
        let contents = if is_key { MARKER_KEY } else { MARKER_CERT };
        self.stage_local_checkout_file(path, contents.as_bytes(), "TLS material")
    }

    /// Uses the repository's documented dotenv template when present; otherwise an empty dotenv
    /// file lets loaders proceed with their normal defaults without inventing configuration.
    fn stage_local_dotenv_file(&mut self, path: &str) -> Result<(), String> {
        let target = std::path::Path::new(path);
        let parent = target
            .parent()
            .ok_or_else(|| format!("dotenv path has no parent: {path}"))?;
        let contents = [".env.example", ".env.sample", ".env.template"]
            .iter()
            .map(|name| parent.join(name))
            .find_map(|candidate| std::fs::read(candidate).ok())
            .unwrap_or_default();
        self.stage_local_checkout_file(path, &contents, "dotenv")
    }

    /// Writes a startup fixture only inside the disposable checkout and records it for teardown.
    fn stage_local_checkout_file(
        &mut self,
        path: &str,
        contents: &[u8],
        kind: &str,
    ) -> Result<(), String> {
        let Runtime::Local {
            checkout_root,
            created_files,
            ..
        } = &mut self.runtime
        else {
            return Err("local startup-file staging requested for a Docker session".to_owned());
        };
        let root = checkout_root
            .canonicalize()
            .map_err(|error| format!("resolving local checkout root: {error}"))?;
        let target = std::path::PathBuf::from(path);
        let parent = target
            .parent()
            .ok_or_else(|| format!("startup-file path has no parent: {path}"))?
            .canonicalize()
            .map_err(|error| format!("resolving TLS parent for {path}: {error}"))?;
        if !parent.starts_with(&root) {
            return Err(format!(
                "refusing to stage {kind} outside the local checkout: {path}"
            ));
        }
        std::fs::write(&target, contents)
            .map_err(|error| format!("staging local {kind} at {path}: {error}"))?;
        created_files.push(target);
        Ok(())
    }

    fn run_local_app(
        &self,
        env: &[RequiredEnv],
        stub_missing_modules: bool,
        mongodb_callback_promises: bool,
        next_development: bool,
        scratch_dirs: &[String],
    ) -> Result<(), String> {
        let Runtime::Local {
            checkout_root,
            app_root,
            log,
            command,
            process,
            tool_dir,
            home_dir,
            ..
        } = &self.runtime
        else {
            return Err("local application requested for a Docker session".to_owned());
        };
        if let Some(mut previous) = process.borrow_mut().take() {
            stop_local_process(&mut previous);
        }
        routes::remove_tables();
        for var in env {
            if var.directory {
                let value = localize_helper_paths(&var.value);
                std::fs::create_dir_all(&value)
                    .map_err(|error| format!("creating {value}: {error}"))?;
            }
        }
        for dir in scratch_dirs {
            let dir = localize_helper_paths(dir);
            std::fs::create_dir_all(&dir).map_err(|error| format!("creating {dir}: {error}"))?;
        }
        let config_home = home_dir.join(".config");
        let data_home = home_dir.join(".local/share");
        let cache_home = home_dir.join(".cache");
        for directory in [
            home_dir.as_path(),
            config_home.as_path(),
            data_home.as_path(),
            cache_home.as_path(),
        ] {
            std::fs::create_dir_all(directory).map_err(|error| {
                format!(
                    "creating private verifier home {}: {error}",
                    directory.display()
                )
            })?;
        }
        if self.run_as.is_some() {
            Self::make_local_run_as_accessible(
                checkout_root.as_path(),
                app_root,
                env,
                scratch_dirs,
                home_dir.as_path(),
            )?;
        }
        let stdout = std::fs::File::create(log)
            .map_err(|error| format!("creating local verifier log: {error}"))?;
        let stderr = stdout
            .try_clone()
            .map_err(|error| format!("opening local verifier log: {error}"))?;
        let next_command = next_development
            .then(|| next_development_command(app_root, self.port))
            .flatten();
        let command = next_command.as_ref().unwrap_or(command);
        let (program, args) = command
            .split_first()
            .ok_or_else(|| "generated start command is empty".to_owned())?;
        let mut child = Command::new(program);
        isolate_local_command(&mut child, home_dir, tool_dir.as_deref())?;
        // Package-manager launchers (`npm start`, `yarn …`) keep the application as a child
        // process. Give every launch its own process group so teardown removes that child too;
        // otherwise it can keep the HTTP port and the next finding is accidentally tested against
        // the preceding repository/service.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            child.process_group(0);
            if let Some((uid, gid)) = self.run_as {
                let current = current_unix_identity().ok_or_else(|| {
                    "local verification could not determine its runtime user".to_owned()
                })?;
                if current == (0, 0) {
                    child.gid(gid).uid(uid);
                } else if current != (uid, gid) {
                    return Err(format!(
                        "local verification cannot run the application as uid {uid}, gid {gid}"
                    ));
                }
            }
        }
        child
            .args(args)
            .current_dir(app_root)
            .env("PORT", self.port.to_string())
            .env("HOST", "127.0.0.1")
            .env("NODE_ENV", "development")
            .env("HOME", home_dir.as_path())
            .env("XDG_CONFIG_HOME", config_home)
            .env("XDG_DATA_HOME", data_home)
            .env("XDG_CACHE_HOME", cache_home)
            .stdout(stdout)
            .stderr(stderr);
        if let Some(node_path) = &self.node_path {
            child.env("NODE_PATH", node_path);
        }
        let mut node_options = vec![
            "--require=/tmp/jss-sink-binding.js",
            "--require=/tmp/jss-routes.js",
        ];
        if self.node_sqlite {
            node_options.push("--experimental-sqlite");
        }
        if stub_missing_modules || mongodb_callback_promises {
            node_options.push("--require=/tmp/jss-launch-shim.js");
        }
        if self.electron_main {
            node_options.push("--require=/tmp/jss-electron-shim.js");
        }
        if stub_missing_modules {
            child.env("JSS_STUB_MISSING_MODULES", "1");
            child.env("JSS_GUARDED_MODULES", self.guarded_modules.join(","));
        }
        if mongodb_callback_promises {
            child.env("JSS_MONGODB_CALLBACK_PROMISES", "1");
        }
        if !node_options.is_empty() {
            child.env("NODE_OPTIONS", node_options.join(" "));
        }
        for var in env {
            child.env(&var.name, localize_helper_paths(&var.value));
        }
        for (name, value) in self.db_env.iter().chain(&self.redis_env) {
            child.env(name, value);
        }
        let child = child
            .spawn()
            .map_err(|error| format!("starting local application: {error}"))?;
        process.replace(Some(child));
        Ok(())
    }

    /// A root-owned `mktemp -d` checkout is mode 0700, so an application deliberately launched as
    /// an unprivileged uid cannot even traverse to its entry file. Add read/traverse permission only
    /// to the disposable checkout chain and make verifier-created runtime directories writable. The
    /// application still runs without privileges and receives no access outside those fixtures.
    #[cfg(unix)]
    fn make_local_run_as_accessible(
        checkout_root: &std::path::Path,
        app_root: &std::path::Path,
        env: &[RequiredEnv],
        scratch_dirs: &[String],
        home_dir: &std::path::Path,
    ) -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;

        let boundary = checkout_root.parent().unwrap_or(checkout_root);
        let mut directories = app_root
            .ancestors()
            .take_while(|path| path.starts_with(boundary))
            .map(std::path::Path::to_path_buf)
            .collect::<Vec<_>>();
        directories.push(boundary.to_path_buf());
        directories.sort();
        directories.dedup();
        for directory in directories {
            let metadata = std::fs::metadata(&directory)
                .map_err(|error| format!("reading {} permissions: {error}", directory.display()))?;
            let mut permissions = metadata.permissions();
            permissions.set_mode(permissions.mode() | 0o055);
            std::fs::set_permissions(&directory, permissions).map_err(|error| {
                format!("opening {} to the app uid: {error}", directory.display())
            })?;
        }
        for directory in env
            .iter()
            .filter(|var| var.directory)
            .map(|var| localize_helper_paths(&var.value))
            .chain(scratch_dirs.iter().map(|dir| localize_helper_paths(dir)))
            .chain(std::iter::once(home_dir.display().to_string()))
        {
            let metadata = std::fs::metadata(&directory)
                .map_err(|error| format!("reading {directory} permissions: {error}"))?;
            let mut permissions = metadata.permissions();
            permissions.set_mode(permissions.mode() | 0o777);
            std::fs::set_permissions(&directory, permissions)
                .map_err(|error| format!("making {directory} writable to the app uid: {error}"))?;
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn make_local_run_as_accessible(
        _checkout_root: &std::path::Path,
        _app_root: &std::path::Path,
        _env: &[RequiredEnv],
        _scratch_dirs: &[String],
        _home_dir: &std::path::Path,
    ) -> Result<(), String> {
        Ok(())
    }

    /// Starts the marker service and the app, and waits for the app to listen.
    fn boot(&mut self) -> Result<(), String> {
        // The marker service: records every path it is asked for. Reached only from inside the
        // private network, as `jss-marker`.
        let mut marker_args = vec![
            "run".to_owned(),
            "-d".to_owned(),
            "--name".to_owned(),
            self.marker.clone(),
            "--network".to_owned(),
            self.network.clone(),
            "--network-alias".to_owned(),
            "jss-marker".to_owned(),
            "--network-alias".to_owned(),
            SSRF_REBIND_HOST.to_owned(),
        ];
        if let Some(host) = self.canary.callback_host() {
            marker_args.extend(["--network-alias".to_owned(), host.to_owned()]);
        }
        marker_args.extend([
            "--entrypoint".to_owned(),
            "node".to_owned(),
            self.tag.clone(),
        ]);
        marker_args.extend(self.marker_command());
        let marker_args: Vec<&str> = marker_args.iter().map(String::as_str).collect();
        docker(&marker_args).map_err(|e| format!("could not start the marker service: {e}"))?;
        if let Some(network) = &self.benign_network
            && let Err(error) = docker(&[
                "network",
                "connect",
                "--alias",
                BENIGN_SSRF_HOST,
                "--ip",
                &network.marker_ip,
                &network.name,
                &self.marker,
            ])
        {
            remove_container(&self.marker);
            return Err(format!(
                "could not connect the marker to the isolated public-control network: {error}"
            ));
        }

        if self.db.is_some() {
            self.start_db()?;
            // Load the app's own shipped database seed (a `mongodump` in the repo) before launch, so
            // its startup initialization finds the configuration it reads out of its own collections.
            self.restore_db_dump();
        }
        if self.redis.is_some() {
            self.start_redis()?;
        }
        self.start_sql()?;
        self.start_from_image()?;
        self.seed_db();
        Ok(())
    }

    /// Starts the app in a container of its own, a few times at most, each time with what the last
    /// start asked for.
    fn start_from_image(&mut self) -> Result<(), String> {
        // An app that refuses to start without an environment variable its deployment supplies
        // (`NOOBOT_WORKSPACE_ROOT is required`) is started again with it set to a neutral value
        // (see [`required_env`]), a few times at most.
        // What it took to start it for an earlier finding is there from the first attempt on.
        let known = Lacked::of(&self.identity);
        let mut env: Vec<RequiredEnv> = self.base_env.clone();
        for setting in known.env {
            if env.iter().all(|have| have.name != setting.name) {
                env.push(setting);
            }
        }
        let mut stub_missing_modules = known.stub_missing_modules;
        let mut mongodb_callback_promises = known.mongodb_callback_promises;
        // Directories the app tried to write into on startup before their parent existed
        // (see [`missing_write_dir`]); mounted as empty writable scratch on the next attempt.
        let mut scratch_dirs: Vec<String> = known.scratch_dirs;
        // TLS key/cert files the app reads to stand up an `https`/`tls` server before it listens
        // (see [`missing_tls_material`]); staged from the self-signed marker pair on the next
        // attempt so the server can bind. Each entry is (container path, is_key).
        let mut cert_files: Vec<(String, bool)> = known.cert_files;
        // Service-account credential JSON files the app reads to initialize the Firebase Admin SDK
        // before it listens (see [`missing_service_account_json`]); staged from the inert placeholder
        // on the next attempt so the app can bind.
        let mut cred_files: Vec<String> = known.cred_files;
        // Runtime configuration files the app refused to start without (see
        // [`missing_config_file_container`]); staged on the next attempt by copying the deployment's
        // own committed template to the path the loader expected.
        let mut config_files: Vec<ConfigStage> = known.config_files;
        let mut generated_config_retry = false;
        // Every value already given to a variable the app's validation rejected (see
        // [`settings::apply_rejected_settings`]), so none is tried twice.
        let mut tried_settings: Vec<(String, String)> = Vec::new();
        let more = self
            .rounds
            .as_ref()
            .map_or(0, |_| start_rounds::MOST_ROUNDS);
        for _ in 0..5 + more {
            self.tls = !cert_files.is_empty();
            let given = self
                .rounds
                .as_ref()
                .map(|rounds| rounds.given.clone())
                .unwrap_or_default();
            let set = given.over(&env, &self.addresses());
            self.run_app(
                &set,
                stub_missing_modules,
                mongodb_callback_promises,
                &scratch_dirs,
                &StartupStaging {
                    cert_files: &cert_files,
                    cred_files: &cred_files,
                    config_files: &config_files,
                    given: &given,
                },
            )?;
            let err = match self.wait_until_serving() {
                Ok(port) => {
                    self.port = port;
                    self.given = given.report(&set);
                    self.settings = set;
                    let base = &self.base_env;
                    env.retain(|setting| !base.contains(setting));
                    Lacked {
                        env,
                        stub_missing_modules,
                        mongodb_callback_promises,
                        scratch_dirs,
                        cert_files,
                        cred_files,
                        config_files,
                    }
                    .remember(&self.identity);
                    return Ok(());
                }
                Err(err) => err,
            };
            let corrected_settings = settings::apply_rejected_settings(
                &mut env,
                &format!("{}\n{err}", self.long_tail_logs()),
                &self.root,
                &[self.service_env_names(), given.names()].concat(),
                &mut tried_settings,
            );
            let mut missing: Vec<RequiredEnv> = Vec::new();
            for wanted in required_env(&err)
                .into_iter()
                .chain(config_env(&err, &self.root))
                .chain(helper_env(&err, &self.root))
            {
                if set.iter().all(|have| have.name != wanted.name)
                    && missing.iter().all(|have| have.name != wanted.name)
                    && !given.replaces(&wanted.name)
                {
                    missing.push(wanted);
                }
            }
            let enable_module_stub = !stub_missing_modules && missing_bare_module(&err);
            let enable_mongodb_callback_promises =
                !mongodb_callback_promises && missing_mongodb_collection_promise(&err);
            let new_dir = missing_write_dir(&err).filter(|dir| !scratch_dirs.contains(dir));
            let new_cert = missing_tls_material(&err)
                .filter(|(path, _)| cert_files.iter().all(|(have, _)| have != path));
            let new_cred = missing_service_account_json(&err, &self.root)
                .filter(|path| cred_files.iter().all(|have| have != path));
            let new_config = missing_config_file_container(&err, &self.root)
                .filter(|stage| config_files.iter().all(|have| have.target != stage.target));
            let retry_generated_config = !generated_config_retry && generated_startup_config(&err);
            if missing.is_empty()
                && !enable_module_stub
                && !enable_mongodb_callback_promises
                && new_dir.is_none()
                && new_cert.is_none()
                && new_cred.is_none()
                && new_config.is_none()
                && !retry_generated_config
                && !corrected_settings
                && self.next_round(&err, &set) != start_rounds::Next::Again
            {
                return Err(err);
            }
            if let Some(stopped) = super::startup::stop(&err) {
                return Err(stopped);
            }
            remove_container(&self.app);
            env.extend(missing);
            stub_missing_modules |= enable_module_stub;
            mongodb_callback_promises |= enable_mongodb_callback_promises;
            generated_config_retry |= retry_generated_config;
            if let Some(dir) = new_dir {
                scratch_dirs.push(dir);
            }
            if let Some(cert) = new_cert {
                cert_files.push(cert);
            }
            if let Some(cred) = new_cred {
                cred_files.push(cred);
            }
            if let Some(config) = new_config {
                config_files.push(config);
            }
        }
        Err("the app still could not start after five launch attempts".to_owned())
    }

    /// Starts the app container, with `env` on top of the variables every app gets, and
    /// `scratch_dirs` mounted as empty writable tmpfs (directories the app writes into on startup
    /// before creating them; see [`missing_write_dir`]).
    fn run_app(
        &self,
        env: &[RequiredEnv],
        stub_missing_modules: bool,
        mongodb_callback_promises: bool,
        scratch_dirs: &[String],
        staging: &StartupStaging,
    ) -> Result<(), String> {
        // The app: on the private network, hardened, its scratch space in tmpfs, no extra
        // privileges, bounded memory, CPUs and processes.
        let mut args: Vec<String> = [
            "--name",
            &self.app,
            "--network",
            &self.network,
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "256",
            "--memory",
            APP_MEMORY,
            "--cpus",
            "2",
            "--tmpfs",
            "/tmp:exec",
            "-e",
            &format!("PORT={}", self.port),
            "-e",
            "HOST=0.0.0.0",
            "-e",
            "NODE_ENV=development",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        if has_init() {
            args.push("--init".to_owned());
        }
        if staging.given.input {
            args.push("--interactive".to_owned());
        }
        // Dependencies installed in a sibling package that bundles this module: point the module's
        // module resolution at that package's `node_modules`, the way the real app does for its
        // bundled code.
        if let Some(node_path) = &self.node_path {
            args.push("-e".to_owned());
            args.push(format!("NODE_PATH={node_path}"));
        }
        // An app that drops root at startup is run as the very uid/gid it drops to, so its
        // `setuid`/`setgid` are legal no-ops to the identity it already holds: the process ends up
        // unprivileged exactly as designed, with no capability added and nothing suppressed.
        if let Some((uid, gid)) = self.run_as {
            args.push("--user".to_owned());
            args.push(format!("{uid}:{gid}"));
        }
        // Node's built-in `node:sqlite` only loads with the `--experimental-sqlite` runtime flag; add
        // it only for an app that references that module, so its own database initialization succeeds
        // instead of throwing on an unavailable module. Adding it for an app that does not use the
        // module changes nothing. The missing-module stub is added only on the launch attempt that
        // needs it.
        // An app that hard-codes its backing service on `localhost`/`127.0.0.1` (a connection string
        // written inline, not read from the injected env) cannot reach the sidecar, which lives on the
        // private network under a service alias. The launch shim then runs a loopback->sidecar TCP
        // forwarder inside the app container so that hard-coded loopback connection reaches the very
        // same MongoDB/Redis/SQL instance the env-configured apps use. Empty (and inert) when no
        // backing service is running.
        let loopback_forward = self.loopback_forward_spec();
        let mut node_options: Vec<String> = vec![
            "--require=/jss-sink-binding.js".to_owned(),
            "--require=/jss-routes.js".to_owned(),
        ];
        if self.node_sqlite {
            node_options.push("--experimental-sqlite".to_owned());
        }
        let load_launch_shim =
            stub_missing_modules || mongodb_callback_promises || !loopback_forward.is_empty();
        if load_launch_shim {
            node_options.push("--require=/jss-launch-shim.js".to_owned());
        }
        if self.electron_main {
            node_options.push("--require=/jss-electron-shim.js".to_owned());
        }
        if self.page_browser.is_some() {
            node_options.push(page_browser::HOOK.to_owned());
        }
        node_options.extend(staging.given.node_option().map(str::to_owned));
        // The shim is also loaded only to forward ports: it stands in for missing modules when the app
        // did not start without them, and never otherwise.
        if stub_missing_modules {
            args.push("-e".to_owned());
            args.push("JSS_STUB_MISSING_MODULES=1".to_owned());
        }
        // Modules the entry file `require`s inside a `try`/`catch` are ones it tolerates the absence
        // of: whenever stand-ins are used, let it re-throw their `MODULE_NOT_FOUND` so the app's own
        // fallback runs, instead of handing back an inert stub whose truthy value crashes that
        // fallback.
        if stub_missing_modules && !self.guarded_modules.is_empty() {
            args.push("-e".to_owned());
            args.push(format!(
                "JSS_GUARDED_MODULES={}",
                self.guarded_modules.join(",")
            ));
        }
        if mongodb_callback_promises {
            args.push("-e".to_owned());
            args.push("JSS_MONGODB_CALLBACK_PROMISES=1".to_owned());
        }
        if !loopback_forward.is_empty() {
            args.push("-e".to_owned());
            args.push(format!("JSS_LOOPBACK_FORWARD={loopback_forward}"));
        }
        if !node_options.is_empty() {
            args.push("-e".to_owned());
            args.push(format!("NODE_OPTIONS={}", node_options.join(" ")));
        }
        // A directory the app names by a variable: its own empty scratch space.
        let mut own_dirs: Vec<&String> = Vec::new();
        for var in env {
            if var.directory {
                own_dirs.push(&var.value);
            }
            args.push("-e".to_owned());
            args.push(format!("{}={}", var.name, var.value));
        }
        // A directory the app writes into at startup before ensuring it exists: its own empty,
        // writable scratch space, so the app's own state seeding succeeds instead of crashing.
        own_dirs.extend(scratch_dirs);
        own_dirs.extend(&staging.given.mounts);
        own_dirs.sort();
        own_dirs.dedup();
        for dir in own_dirs {
            args.push("--tmpfs".to_owned());
            args.push(dir.clone());
        }
        for (name, value) in self
            .db_env
            .iter()
            .chain(&self.redis_env)
            .chain(&self.service_env)
            .filter(|(name, _)| !staging.given.replaces(name))
        {
            args.push("-e".to_owned());
            args.push(format!("{name}={value}"));
        }
        args.extend(self.browser_options());
        args.push(self.tag.clone());
        // A TLS server reads its key/cert off the filesystem before it listens; when those files are
        // absent the app exits on startup. Stage the self-signed marker pair (already baked into the
        // image, and trusted by the app through `NODE_EXTRA_CA_CERTS`) at the exact paths the app
        // read, then `exec` the app's own launch command unchanged. This satisfies a genuine runtime
        // precondition — a server needs a certificate to serve TLS — without altering the app, and
        // the key/cert are a matching pair so the handshake the driver performs is real.
        if let Some(command) = self.startup_staging_command(
            staging.cert_files,
            staging.cred_files,
            staging.config_files,
            staging.given,
        ) {
            args.push("sh".to_owned());
            args.push("-c".to_owned());
            args.push(command);
        }
        self.start_app(&args)
            .map_err(|e| format!("could not start the app: {e}"))?;
        if let Some(network) = &self.benign_network
            && let Err(error) = docker(&["network", "connect", &network.name, &self.app])
        {
            remove_container(&self.app);
            return Err(format!(
                "could not connect the app to the isolated public-control network: {error}"
            ));
        }
        Ok(())
    }

    /// The `sh -c` launch wrapper that stages verifier and requested startup fixtures, then `exec`s
    /// the app's own launch command (the image `CMD`). Read canaries must be created here rather than
    /// only while building the image: the hardened runtime mounts `/tmp` as a fresh tmpfs.
    /// TLS key/cert files are copied from the self-signed marker pair (`/jss-marker.key`,
    /// `/jss-marker.crt`); service-account credential JSON files from the inert placeholder
    /// (`/jss-service-account.json`). The app's command is taken verbatim from its manifest/entry (see
    /// [`start_command`]); only a filesystem fixture is added ahead of it.
    fn startup_staging_command(
        &self,
        cert_files: &[(String, bool)],
        cred_files: &[String],
        config_files: &[ConfigStage],
        given: &start_rounds::Given,
    ) -> Option<String> {
        let argv: Vec<String> = serde_json::from_str(&self.start_command).ok()?;
        if argv.is_empty() {
            return None;
        }
        let exec = argv
            .iter()
            .map(|word| shell_quote(word))
            .collect::<Vec<_>>()
            .join(" ");
        let mut script = self.browser_links().to_owned();
        script.push_str(&canary_staging_command(&self.canary));
        for (path, is_key) in cert_files {
            let source = if *is_key {
                "/jss-marker.key"
            } else {
                "/jss-marker.crt"
            };
            script.push_str(&format!("cp {} {} && ", source, shell_quote(path)));
        }
        for path in cred_files {
            script.push_str(&format!(
                "cp /jss-service-account.json {} && ",
                shell_quote(path)
            ));
        }
        // Reproduce the deployment's own first-run step: copy its committed config template to the
        // path the loader read (only when that template exists in the checkout; see
        // [`missing_config_file_container`]). The copy is skipped if the target already exists, so a
        // config the checkout did ship is never clobbered.
        for stage in config_files {
            script.push_str(&format!(
                "[ -f {target} ] || cp {template} {target} && ",
                target = shell_quote(&stage.target),
                template = shell_quote(&stage.template)
            ));
        }
        script.push_str(&given.staging());
        // Apply the app's database schema the way its own tooling does, now that its databases run.
        if let Some(init) = &self.init {
            script.push_str(init);
        }
        script.push_str(&format!("exec {exec}"));
        Some(script)
    }

    /// The `localport:sidecarhost:sidecarport` forwarding routes the launch shim installs on the app
    /// container's loopback, one per running backing service, so an application that hard-codes its
    /// database/cache on `localhost`/`127.0.0.1` still reaches the real sidecar (which only answers
    /// on the private network, under a service alias). The host of each route is the sidecar's own
    /// canonical network alias — the same name the injected connection env points at — so no traffic
    /// leaves the disposable sandbox and nothing about the query is fabricated: the app talks to the
    /// actual MongoDB/Redis/SQL server. Empty when no backing service runs (the shim then forwards
    /// nothing); an app that already connects by the alias is unaffected, since the forwarder only
    /// occupies the otherwise-unused loopback service ports.
    fn loopback_forward_spec(&self) -> String {
        let mut routes: Vec<String> = Vec::new();
        if self.db.is_some() {
            routes.push(format!("27017:{}:27017", DB_ALIASES[0]));
        }
        if self.redis.is_some() {
            routes.push(format!("6379:{}:6379", REDIS_ALIASES[0]));
        }
        for (_, sidecar) in &self.sql {
            if let Some(alias) = sidecar.aliases.first() {
                let port = sidecar.port();
                routes.push(format!("{port}:{alias}:{port}"));
            }
        }
        routes.join(",")
    }

    fn start_db(&self) -> Result<(), String> {
        let Some(db) = self.db.as_deref() else {
            return Ok(());
        };
        let mut args = vec![
            "run",
            "-d",
            "--name",
            db,
            "--network",
            &self.network,
            "--memory",
            DATABASE_MEMORY,
            "--tmpfs",
            "/data/db",
        ];
        // A name a SQL database answers to is not also MongoDB's (`db` may be Postgres).
        let taken: Vec<&str> = self
            .sql
            .iter()
            .flat_map(|(_, s)| s.aliases.iter().map(String::as_str))
            .collect();
        for alias in DB_ALIASES
            .iter()
            .copied()
            .chain(self.mongo_aliases.iter().map(String::as_str))
            .filter(|alias| !taken.contains(alias))
        {
            args.push("--network-alias");
            args.push(alias);
        }
        let image = self
            .mongo_image
            .clone()
            .unwrap_or_else(|| DB_IMAGE.to_owned());
        args.push(&image);
        // An older image a repository pins (`mongo:4.0.4`) may be published for amd64 only.
        if let Err(error) = docker(&args) {
            if !error.contains("no matching manifest") {
                return Err(format!("could not start the database sidecar: {error}"));
            }
            remove_container(db);
            args.splice(2..2, ["--platform", "linux/amd64"]);
            docker(&args)
                .map_err(|error| format!("could not start the database sidecar: {error}"))?;
        }
        let deadline =
            std::time::Instant::now() + super::startup::bounded(std::time::Duration::from_secs(40));
        for turn in 1.. {
            if std::time::Instant::now() >= deadline {
                break;
            }
            // The server says so itself. Its shell is asked only now and then: that is a program of
            // Node, which takes a second to begin.
            let logs = self.tail_logs(db).to_lowercase();
            if logs.contains("waiting for connections") {
                return Ok(());
            }
            let ping = (turn % 8 == 0).then(|| {
                self.exec(
                    db,
                    &[
                        self.mongo_shell(),
                        "--quiet",
                        "--eval",
                        "db.runCommand({ping:1}).ok",
                    ],
                )
            });
            if ping
                .and_then(Result::ok)
                .filter(|output| output.status.success())
                .is_some_and(|output| String::from_utf8_lossy(&output.stdout).trim() == "1")
            {
                return Ok(());
            }
            if !self.container_running(db) {
                return Err(format!(
                    "the database sidecar exited before it was ready:\n{}",
                    self.tail_logs(db)
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(400));
        }
        Err(
            super::startup::stop("the database sidecar was not ready yet").unwrap_or_else(|| {
                "the database sidecar did not become ready within 40s".to_owned()
            }),
        )
    }

    /// Starts each SQL database the app needs (see [`super::services`]) on the private network, under
    /// the names the app connects to, with bounded memory and the repository's init scripts mounted
    /// read-only, and waits until it accepts TCP connections — which the official images only do once
    /// their initialization (users, database, init scripts) has finished.
    fn start_sql(&self) -> Result<(), String> {
        for (container, sidecar) in &self.sql {
            let mut args: Vec<String> = [
                "run",
                "-d",
                "--name",
                container,
                "--network",
                &self.network,
                "--memory",
                DATABASE_MEMORY,
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
            // Official database images declare persistent VOLUME paths. Verification data is
            // disposable, so mount those paths as tmpfs instead of leaking anonymous Docker
            // volumes when a process is interrupted between `run` and teardown.
            args.push("--tmpfs".to_owned());
            args.push(sidecar.kind.data_dir(&sidecar.image).to_owned());
            for alias in &sidecar.aliases {
                args.push("--network-alias".to_owned());
                args.push(alias.clone());
            }
            for (name, value) in &sidecar.container_env {
                args.push("-e".to_owned());
                args.push(format!("{name}={value}"));
            }
            for (source, target) in &sidecar.mounts {
                args.push("-v".to_owned());
                args.push(format!("{}:{target}:ro", source.display()));
            }
            let run = |platform: Option<&str>| {
                let mut full = args.clone();
                if let Some(platform) = platform {
                    full.splice(2..2, ["--platform".to_owned(), platform.to_owned()]);
                }
                full.push(sidecar.image.clone());
                let refs: Vec<&str> = full.iter().map(String::as_str).collect();
                docker(&refs)
            };
            // An image published for amd64 only (`mysql:5.7`) runs emulated on an arm64 host.
            if let Err(error) = run(None) {
                if !error.contains("no matching manifest") {
                    return Err(format!(
                        "could not start the {} database sidecar: {error}",
                        sidecar.image
                    ));
                }
                remove_container(container);
                run(Some("linux/amd64")).map_err(|error| {
                    format!(
                        "could not start the {} database sidecar: {error}",
                        sidecar.image
                    )
                })?;
            }
            let port = sidecar.port().to_string();
            let password = format!("-p{}", sidecar.password);
            let user = format!("-u{}", sidecar.user);
            let probe: Vec<&str> = match sidecar.kind {
                super::services::SqlKind::Postgres => vec![
                    "pg_isready",
                    "-h",
                    "127.0.0.1",
                    "-p",
                    &port,
                    "-U",
                    &sidecar.user,
                ],
                super::services::SqlKind::Mysql => {
                    let mut probe = vec![
                        "mysqladmin",
                        "ping",
                        "--silent",
                        "--protocol=tcp",
                        "-h",
                        "127.0.0.1",
                        "-P",
                        &port,
                        &user,
                    ];
                    if !sidecar.password.is_empty() {
                        probe.push(&password);
                    }
                    probe
                }
            };
            let mut ready = false;
            let deadline = std::time::Instant::now()
                + super::startup::bounded(std::time::Duration::from_secs(180));
            while std::time::Instant::now() < deadline {
                if self
                    .exec(container, &probe)
                    .is_ok_and(|output| output.status.success())
                {
                    ready = true;
                    break;
                }
                if !self.container_running(container) {
                    return Err(format!(
                        "the {} database sidecar exited before it was ready:\n{}",
                        sidecar.image,
                        self.tail_logs(container)
                    ));
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            if !ready {
                let waiting = format!("the {} database sidecar was not ready yet", sidecar.image);
                return Err(super::startup::stop(&waiting).unwrap_or_else(|| {
                    format!(
                        "the {} database sidecar did not become ready within 180s",
                        sidecar.image
                    )
                }));
            }
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                eprintln!(
                    "[verify] sql sidecar {} ({}) ready as {:?}",
                    container, sidecar.image, sidecar.aliases
                );
            }
        }
        Ok(())
    }

    /// The MongoDB shell inside the database sidecar: `mongosh` (5.0 and later images) or the
    /// legacy `mongo` (older images a repository may pin). Looked up once per session.
    fn mongo_shell(&self) -> &'static str {
        if let Some(shell) = self.mongo_shell.get() {
            return shell;
        }
        let Some(db) = self.db.as_deref() else {
            return "mongosh";
        };
        let has_mongosh = self
            .exec(db, &["sh", "-c", "command -v mongosh"])
            .is_ok_and(|output| output.status.success());
        let shell = if has_mongosh { "mongosh" } else { "mongo" };
        // Only remember the answer once the container is up to give one.
        if self.container_running(db) {
            self.mongo_shell.set(Some(shell));
        }
        shell
    }

    fn start_redis(&self) -> Result<(), String> {
        let Some(redis) = self.redis.as_deref() else {
            return Ok(());
        };
        let mut args = vec![
            "run",
            "-d",
            "--name",
            redis,
            "--network",
            &self.network,
            "--memory",
            "256m",
        ];
        let named = self.rounds.as_ref().map_or_else(Vec::new, |rounds| {
            rounds.given.aliases("redis", &REDIS_ALIASES)
        });
        for alias in REDIS_ALIASES
            .into_iter()
            .chain(named.iter().map(String::as_str))
        {
            args.push("--network-alias");
            args.push(alias);
        }
        args.push(REDIS_IMAGE);
        docker(&args).map_err(|error| format!("could not start the Redis sidecar: {error}"))?;
        let deadline =
            std::time::Instant::now() + super::startup::bounded(std::time::Duration::from_secs(40));
        while std::time::Instant::now() < deadline {
            let ping = self.exec(redis, &["redis-cli", "ping"]);
            if ping
                .ok()
                .filter(|output| output.status.success())
                .is_some_and(|output| String::from_utf8_lossy(&output.stdout).trim() == "PONG")
            {
                return Ok(());
            }
            if !self.container_running(redis) {
                return Err(format!(
                    "the Redis sidecar exited before it was ready:\n{}",
                    self.tail_logs(redis)
                ));
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        Err(super::startup::stop("the Redis sidecar was not ready yet")
            .unwrap_or_else(|| "the Redis sidecar did not become ready within 40s".to_owned()))
    }

    /// Load the application's own database seed into the sidecar before launch, when the repository
    /// ships a `mongodump` (a directory of `<collection>.bson` files beside their `.metadata.json`).
    /// A real deployment restores this dump, so the app's startup initialization — which reads
    /// required configuration (a JWT signing secret, feature flags) out of its own collections and
    /// crashes when they are absent — finds the data it needs and the server reaches `listen`. The
    /// dump is restored into the verifier's application database, the one the app is pointed at, so
    /// the running server reads it exactly as it would in production. Best-effort: a repository with
    /// no dump, or a restore error, leaves the database empty — the same state as before.
    fn restore_db_dump(&self) {
        let Some(db) = self.db.as_deref() else {
            return;
        };
        let Some(dump) = mongodump_dir(&self.root) else {
            return;
        };
        let Some(dump_str) = dump.to_str() else {
            return;
        };
        let dest = format!("{db}:/jss-db-dump");
        if Command::new("docker")
            .args(["cp", dump_str, &dest])
            .output()
            .is_err()
        {
            return;
        }
        let output = self.exec(
            db,
            &["mongorestore", "--drop", "--db", DB_NAME, "/jss-db-dump"],
        );
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            let (code, message) = match output {
                Ok(output) => (
                    output.status.code(),
                    String::from_utf8_lossy(&output.stderr)
                        .lines()
                        .last()
                        .unwrap_or_default()
                        .to_owned(),
                ),
                Err(error) => (None, error),
            };
            eprintln!("[verify] db restore {dump_str} -> {code:?} {message}");
        }
    }

    /// Not a collection of accounts: with a record in there an app takes itself for one that is set
    /// up already and makes no first account any more. A query of the attack's own on it gets a record
    /// later (see [`Self::enable_db_profiling`]).
    fn seed_db(&self) {
        let Some(db) = self.db.as_deref() else {
            return;
        };
        let script = "db.getMongo().getDBNames().forEach(function(n){\
            if(['admin','local','config'].indexOf(n)>=0)return;\
            var d=db.getSiblingDB(n);\
            d.getCollectionNames().forEach(function(c){\
              if(/user|account|admin|owner|member/i.test(c))return;\
              try{if(d.getCollection(c).countDocuments({})===0)\
                d.getCollection(c).insertOne({jss_seed:1});}catch(e){}\
            });\
          });";
        let output = self.exec(db, &[self.mongo_shell(), "--quiet", "--eval", script]);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            let (code, message) = match output {
                Ok(output) => (
                    output.status.code(),
                    String::from_utf8_lossy(&output.stderr).trim().to_owned(),
                ),
                Err(error) => (None, error),
            };
            let list = "db.getMongo().getDBNames().forEach(function(n){\
                if(['admin','local','config'].indexOf(n)>=0)return;\
                var d=db.getSiblingDB(n);\
                d.getCollectionNames().forEach(function(c){\
                  print(n+'.'+c+'='+d.getCollection(c).countDocuments({}));\
                });\
              });";
            let listing = self
                .exec(db, &[self.mongo_shell(), "--quiet", "--eval", list])
                .ok()
                .map(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .trim()
                        .replace('\n', " | ")
                })
                .unwrap_or_default();
            eprintln!("[verify] db seed -> {code:?} {message} || state: {listing}");
        }
    }

    /// Turn on full operation profiling on every application database. A read-only query sink
    /// (`Model.findOne(...)`) never creates its collection on a driver that does not auto-create on
    /// read (Mongoose 5's `autoCreate` defaults off), so the startup seed cannot know the collection
    /// exists and the match-all/match-none differential has no document to observe. Profiling records
    /// the namespace of every command the server receives, so a single benign request reveals exactly
    /// which collection(s) the sink reads — without guessing a name from the source. Enable it before
    /// the benign probe request; [`Session::seed_profiled_collections`] consumes the log afterwards.
    fn enable_db_profiling(&self) {
        let Some(db) = self.db.as_deref() else {
            return;
        };
        // Profile every database that already holds data (from `getDBNames()`), plus every database
        // the app names in its own connection string. A read-only sink's database is never created on
        // disk, so `getDBNames()` omits it and its query would go unrecorded; naming it (each name is
        // restricted to MongoDB-legal identifier characters, so it cannot break out of the script
        // literal) enables profiling on the exact database the sink queries. Enabling profiling on a
        // not-yet-existing named database creates it, which is also what lets the recorded collection
        // be seeded for the differential.
        let mut script = String::from(ENABLE_PROFILING_SCRIPT);
        for name in &self.mongo_databases {
            script.push_str(&format!(
                "try{{db.getSiblingDB('{name}').setProfilingLevel(2);}}catch(e){{}}"
            ));
        }
        let _ = self.exec(db, &[self.mongo_shell(), "--quiet", "--eval", &script]);
    }

    /// Read the profiler log written since [`Session::enable_db_profiling`], and for every collection
    /// a command targeted that is still empty, insert one seed document. This materializes exactly the
    /// collections the sink's request actually queried — including a read-only sink's collection the
    /// driver never auto-created — so a match-all operator (`{$ne}`) can return a record the match-none
    /// controls (`$eq`, `$in: []`) do not. Profiling is then disabled and its capped log dropped so the
    /// seeded documents are the only state the differential depends on.
    fn seed_profiled_collections(&self) {
        let Some(db) = self.db.as_deref() else {
            return;
        };
        let _ = self.exec(
            db,
            &[
                self.mongo_shell(),
                "--quiet",
                "--eval",
                SEED_PROFILED_SCRIPT,
            ],
        );
    }

    /// Plant a single record that a document-filtering NoSQL sink's own query selects, so the
    /// match-all/match-none differential has a pre-existing document to move. Profiling is turned on,
    /// one benign match-none request is sent — its injected field carries the per-run sentinel, so the
    /// recorded query filter contains it — and the observed filter is turned into a document: each
    /// scalar equality is copied verbatim (the `email` the handler ANDs in), and the one operator
    /// field that references the sentinel is set to a present value that the match-all `{$ne:<sentinel>}`
    /// selects while the match-none controls (`$eq`, `$in: []`) do not. Guard queries that do not
    /// reference the sentinel — an earlier `{verified:true}` pre-check that must *not* match for the
    /// sink to run — contribute no fields, so the planted record stays reachable. Every collection,
    /// field and value comes from the query the app actually ran; nothing is derived from a name.
    ///
    /// `value` is what the field gets. Whether a record was planted.
    fn seed_nosql_lookup_record(&self, cases: &[payload::NosqlCase], value: &str) -> bool {
        let (Some(db), Some(first)) = (self.db.as_deref(), cases.first()) else {
            return false;
        };
        self.enable_db_profiling();
        let _ = self.fetch(&first.match_none_eq);
        std::thread::sleep(std::time::Duration::from_secs(2));
        let script = nosql_lookup_seed_script(&first.absent, value);
        let output = self.exec(db, &[self.mongo_shell(), "--quiet", "--eval", &script]);
        let (code, message) = match output {
            Ok(output) => (
                output.status.code(),
                String::from_utf8_lossy(&output.stdout).trim().to_owned(),
            ),
            Err(error) => (None, error),
        };
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!("[verify] nosql lookup seed -> {code:?} {message}");
        }
        let planted = message
            .rsplit_once("planted=")
            .map(|(_, count)| count.trim());
        planted.is_some_and(|count| count != "0")
    }

    /// Polls from inside the app's own container until the app answers on a port, or the
    /// deadline passes, and returns that port.
    /// Ports a locally launched application may be listening on, and ports that certainly belong
    /// to some other process on this host. Only the launched process group's own sockets count
    /// when `lsof` can attribute them: on a shared host another service opening a port while the
    /// application boots would otherwise be taken for the application, and every request of the
    /// verification would go to that service instead. Without attribution, every port that
    /// started listening since the session began is a candidate, as before.
    fn local_port_candidates(&self) -> (Vec<u16>, Vec<u16>) {
        let Runtime::Local { process, .. } = &self.runtime else {
            return (Vec::new(), Vec::new());
        };
        let new_since_start = |ports: Vec<u16>| {
            ports
                .into_iter()
                .filter(|port| !self.local_baseline_ports.contains(port))
                .collect::<Vec<_>>()
        };
        let listening = new_since_start(local_listening_ports());
        let group = process.borrow().as_ref().map(Child::id);
        match group.and_then(local_group_listening_ports) {
            Some(owned) => {
                let foreign = listening
                    .into_iter()
                    .filter(|port| !owned.contains(port))
                    .collect();
                (new_since_start(owned), foreign)
            }
            None => (listening, Vec::new()),
        }
    }

    fn wait_until_listening(&self) -> Result<u16, String> {
        // Up to ~90s: `npm start` may build first, unless the candidate's startup budget has less
        // left (see [`super::startup`]). Each probe is one Node process that keeps trying for a few
        // seconds, so a slow boot costs a handful of `docker exec`s rather than one per second.
        // A local session shares its network namespace with its datastore sidecars. Their ports are
        // already listening before the application starts and must not be mistaken for a hard-coded
        // application HTTP port while `npm start` is still booting.
        let excluded = match &self.runtime {
            Runtime::Local { .. } => local_excluded_ports(
                &self.local_baseline_ports,
                self.local_marker_port,
                self.db.is_some(),
                self.redis.is_some(),
            ),
            Runtime::Docker => Vec::new(),
        };
        let limit = std::time::Duration::from_secs(LISTEN_WAIT_S);
        let wait = super::startup::bounded(limit);
        let deadline = std::time::Instant::now() + wait;
        loop {
            let (candidates, foreign) = self.local_port_candidates();
            let mut excluded = excluded.clone();
            excluded.extend(foreign);
            // In its own network namespace only the app listens, so one probe can keep trying. A
            // local app shares the host's: the ports other processes open are re-read before every
            // single attempt, so the probe tries once.
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let window = match &self.runtime {
                Runtime::Docker => {
                    left.min(std::time::Duration::from_millis(LISTEN_PROBE_WINDOW_MS))
                }
                Runtime::Local { .. } => std::time::Duration::ZERO,
            };
            let script = listening_probe_excluding_candidates(
                self.port,
                &excluded,
                &candidates,
                window.as_millis() as u64,
            );
            let probe_started = std::time::Instant::now();
            let probe = self.exec(&self.app, &["node", "-e", &script]);
            if let Some(port) = probe.ok().filter(|o| o.status.success()).and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u16>()
                    .ok()
            }) {
                return Ok(port);
            }
            // Give up early if the app container has already exited.
            if !self.container_running(&self.app) {
                return Err(format!(
                    "the app exited before it listened:\n{}",
                    self.settled_tail_logs(&self.app)
                ));
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            // A probe that could not run at all returns at once; keep the old one-second pace then.
            if let Some(rest) =
                std::time::Duration::from_secs(1).checked_sub(probe_started.elapsed())
            {
                std::thread::sleep(
                    rest.min(deadline.saturating_duration_since(std::time::Instant::now())),
                );
            }
        }
        let logs = self.tail_logs(&self.app);
        if wait < limit {
            return Err(super::startup::exhausted_error(&format!(
                "the app had not listened yet:\n{logs}"
            )));
        }
        // Also when it could: another program may have the port on one address only.
        let taken = self.local_baseline_ports.contains(&self.port);
        let taken = taken.then(|| format!(", and its port {} was in use before", self.port));
        Err(format!(
            "the app did not listen within {LISTEN_WAIT_S}s{}:\n{logs}",
            taken.unwrap_or_default()
        ))
    }

    /// Sends every derived request for a probe and reports the first that reproduces, or that
    /// none did.
    /// Report an outcome observed in this session, accounting for any backing service the sandbox
    /// could not provide (see [`qualify_reduced_environment`]).
    pub fn qualify(&self, outcome: Outcome) -> Outcome {
        qualify_reduced_environment(outcome, &self.unavailable_services)
    }

    /// Whether the app can be relaunched with a changed file: always in Docker (its container is
    /// restarted), and in the local runtime once a launch has succeeded (the process is relaunched
    /// with the same settings).
    pub fn can_relaunch(&self) -> bool {
        matches!(self.runtime, Runtime::Docker) || self.local_launch.is_some()
    }

    /// The HTTP status the route gives the probe's own request carrying a plain, harmless value
    /// instead of the payload: the legitimate behavior a fix must leave unchanged.
    /// The benign status and whether a stored, second-order route returned the exact harmless
    /// value planted through its write route. The latter is a functional control strong enough to
    /// prove a fix that replaces an unnecessary dangerous sink instead of merely wrapping it.
    pub fn benign_status_and_value(&mut self, probe: &Probe) -> Option<(u16, bool)> {
        // The attack may have ended the app, more often than it is started again during one.
        self.stand_up();
        if let Some(write) = &probe.stored_write {
            return self.stored_benign_status(probe, write);
        }
        // An archive traversal is exercised with a binary multipart ZIP. The generic benign
        // request cannot represent that body and commonly gets a route-level 400, which would let
        // a candidate preserve only the upload error path and still look safe. Drive one ordinary
        // in-root archive entry instead and require the planned write sink to execute. Fix proof
        // can then show both halves of the contract: traversal is rejected, normal extraction is
        // preserved.
        if probe.class == jss_core::VulnClass::PathTraversal && probe.archive_upload {
            return self.archive_benign_status(probe);
        }
        // A fixed-upstream SSRF route can legitimately answer 4xx/5xx even though it still reached
        // its intended outbound client. In Docker, send a per-session token to a public-looking IP
        // on the second internal network and require that exact hit. Local verification cannot
        // provide that network, so it retains the exact-sink observation as a weaker fallback.
        // A candidate relaunch restarts the application. In-memory sessions (and tokens signed by
        // an ephemeral key) from the original exploit may therefore be invalid even though the
        // route still has exactly the same authentication contract. Mint a session for this app
        // instance before observing the benign request; otherwise an auth rejection can look like
        // preserved behavior or a successful fix.
        let credential = self.credential_for(probe).ok()?;
        // The exploit was sent with the fields the app asked for: its ordinary request has them too.
        let completed = self.completed(probe, credential.as_ref());
        let probe = &completed;
        let marker_before =
            (probe.class == jss_core::VulnClass::Ssrf).then(|| self.begin_sink_observation());
        // A proxy whose exploit put the attacker's host in the request path itself forwards to an
        // upstream it hard-codes: no harmless URL replaces the attacker's, and that upstream is
        // unreachable in the sandbox. Its legitimate behavior is that an ordinary path still
        // reaches the planned outbound sink, observed by the exact-sink marker.
        let fixed_upstream = (probe.class == jss_core::VulnClass::Ssrf)
            .then(|| {
                self.last_verified_attempt
                    .borrow()
                    .as_ref()
                    .and_then(|attempt| {
                        payload::fixed_upstream_benign_from_verified_ssrf(
                            attempt,
                            FIXED_UPSTREAM_BENIGN_PATH,
                        )
                    })
            })
            .flatten();
        // A token never sent before, for the same reason every exploit replay gets one: an app
        // that refuses a URL it has already stored would answer every benign control after the
        // first one differently, and a correct candidate would look like it broke the route.
        // Text for the page of a browser names no address: it is kept when it still gets to the page.
        let only_text = probe.page.is_some_and(|page| !page.names_an_address());
        let isolated_token = (probe.class == jss_core::VulnClass::Ssrf
            && self.benign_network.is_some()
            && fixed_upstream.is_none()
            && !only_text)
            .then(|| self.fresh_replay_token());
        let isolated_before = isolated_token
            .as_deref()
            .map(|token| marker_hit_count(&self.tail_logs(&self.marker), token));
        let benign = if let Some(fixed) = fixed_upstream.clone() {
            fixed
        } else if isolated_token.is_some() || only_text {
            let token = isolated_token.as_deref().unwrap_or_default();
            let address = format!("{BENIGN_SSRF_URL}{token}");
            let value = match probe.page {
                Some(page) => page.ordinary(&address),
                None => address,
            };
            self.last_verified_attempt
                .borrow()
                .as_ref()
                .and_then(|attempt| payload::benign_from_verified_ssrf(attempt, &value))
                .unwrap_or_else(|| payload::benign_with_value(probe, &value))
        } else if probe.class == jss_core::VulnClass::Xxe {
            self.last_verified_attempt
                .borrow()
                .as_ref()
                .and_then(payload::benign_from_verified_xxe)
                .unwrap_or_else(|| payload::benign(probe))
        } else if probe.class == jss_core::VulnClass::JwtForgery {
            // The route with the token the app itself issues (its own login, minted for this app
            // instance): a repair must keep accepting it.
            Attempt {
                verb: probe.method.verb(&probe.entry),
                target: payload::fill_remaining(&probe.path, &probe.path_fillers),
                body: None,
                headers: Vec::new(),
                signal: Signal::InResponse,
            }
        } else {
            payload::benign(probe)
        };
        let benign = self.with_credential(&benign, credential.as_ref());
        // A redirect is kept only when the harmless path of the app is still where it leads: a fix that
        // sends every request to one place answers with the same status.
        let (benign_body, status, leads_to) = if probe.class == jss_core::VulnClass::OpenRedirect {
            let output = self.drive(&benign).ok()?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            (
                String::from_utf8_lossy(&output.stdout).into_owned(),
                parse_driver_meta(&stderr).0,
                runtime::driver_header(&stderr, "location"),
            )
        } else {
            let (body, status, _) = self.fetch_meta(&benign)?;
            (body, status, None)
        };
        let status = status?;
        let still_leads =
            leads_to.is_some_and(|location| payload::keeps_redirect_target(status, &location));
        if let Some(marker_before) = marker_before {
            self.finish_sink_observation(marker_before);
        }
        let isolated_reached =
            isolated_token
                .as_deref()
                .zip(isolated_before)
                .is_some_and(|(token, before)| {
                    for _ in 0..self.looks_for_a_page().max(20) {
                        if marker_hit_count(&self.tail_logs(&self.marker), token) > before {
                            return true;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    false
                });
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some()
            && probe.class == jss_core::VulnClass::Ssrf
        {
            eprintln!(
                "[verify] benign-ssrf target={} status={} reached={} body[{}] marker-logs[{}]",
                benign.target,
                status,
                isolated_reached,
                response_excerpt(&benign_body),
                self.tail_logs(&self.marker)
            );
        }
        // A socket.io event the handler never acks (204) shows no behavior a change could keep or
        // break, so it gives no control at all, the same as a route that answers nothing.
        (!(probe.method == Method::Socket && status == 204)).then_some((
            status,
            still_leads
                || probe.class == jss_core::VulnClass::Ssrf
                    && (isolated_reached
                        || ((self.benign_network.is_none()
                            || fixed_upstream.is_some()
                            || only_text)
                            && self.last_sink_hit.get())),
        ))
    }

    /// The status that the probe's route answers a request without the reported value with.
    pub fn status_without_value(&self, probe: &Probe) -> Option<u16> {
        let credential = self.credential_for(probe).ok()?;
        let request = payload::without_value(&self.with_known_records(probe))?;
        let request = self.with_credential(&request, credential.as_ref());
        self.fetch_meta(&request)?.1
    }

    /// The same for a page that shows the value.
    pub fn page_status_without_value(&self, probe: &super::plan::ReflectedXss) -> Option<u16> {
        let request = super::reflected::request_without_value(probe)?;
        self.fetch_meta(&self.page_request(probe, request))?.1
    }

    /// Exercise the legitimate HTML contract of an SSRF route whose direct fallback is being
    /// rebound to a checkout-local HTTPS content gateway. The ordinary SSRF benign control points
    /// at an isolated Docker marker, which an external gateway intentionally cannot reach. This
    /// separate control therefore drives a standards-reserved public HTML document and requires
    /// both the planned fallback sink and recognizable document content to survive the change.
    ///
    /// This is deliberately a route-level control rather than a direct request to a particular
    /// gateway: the gateway authority remains captured from the checkout, while the same input,
    /// route, authentication and response-processing code are compared before and after the fix.
    pub fn gateway_html_benign_status_and_value(
        &mut self,
        probe: &Probe,
        gateway_prefix: &str,
    ) -> Option<(u16, bool)> {
        if probe.class != jss_core::VulnClass::Ssrf {
            return None;
        }
        self.resume_local_app().ok()?;
        let marker = format!("JSSPECTOR_GATEWAY_HTML_{}", self.nonce);
        let fixture_url = format!("https://jsspector.invalid/{marker}");
        let credential = self.credential_for(probe).ok()?;
        let benign = self
            .last_verified_attempt
            .borrow()
            .as_ref()
            .and_then(|attempt| payload::benign_from_verified_ssrf(attempt, &fixture_url))
            .unwrap_or_else(|| payload::benign_with_value(probe, &fixture_url));
        let mut benign = self.with_credential(&benign, credential.as_ref());
        benign.headers.push((
            "X-JSSpector-Gateway-Fixture".to_owned(),
            format!("{gateway_prefix}|{fixture_url}|{marker}"),
        ));
        let marker_before = self.begin_sink_observation();
        let (body, status, _) = self.fetch_meta(&benign)?;
        self.finish_sink_observation(marker_before);
        let status = status?;
        let preserves_html = self.last_sink_hit.get() && body.contains(&marker);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] benign-gateway-html target={} status={} sink-hit={} content={} body[{}] app-logs[{}]",
                benign.target,
                status,
                self.last_sink_hit.get(),
                body.contains(&marker),
                response_excerpt(&body),
                self.tail_logs(&self.app),
            );
        }
        Some((status, preserves_html))
    }

    /// Drive a concrete existing in-root path and require the exact planned sink to run. This is
    /// the functional control for a deterministic path-read fix; a generic missing placeholder
    /// returning HTTP 500 is deliberately insufficient.
    pub fn path_read_benign_status_and_value(
        &mut self,
        probe: &Probe,
        value: &str,
    ) -> Option<(u16, bool)> {
        let credential = self.credential_for(probe).ok()?;
        let request = self.with_credential(
            &payload::benign_with_value(&self.with_known_records(probe), value),
            credential.as_ref(),
        );
        let marker_before = self.begin_sink_observation();
        let (_, status, _) = self.fetch_meta(&request)?;
        self.finish_sink_observation(marker_before);
        let status = status?;
        // The service of an SSRF may be out of reach here.
        let served = probe.class == jss_core::VulnClass::Ssrf || (200..400).contains(&status);
        Some((status, served && self.last_sink_hit.get()))
    }

    /// Exercises the legitimate two-request behavior of a stored finding. A plain value must be
    /// accepted by the write route and the authenticated read route must still answer after a fix.
    /// Checking only the read route anonymously would preserve an auth rejection (often HTTP 400)
    /// and could incorrectly call a change proven without demonstrating useful application
    /// behavior.
    fn stored_benign_status(
        &mut self,
        probe: &Probe,
        write: &super::plan::StoredWrite,
    ) -> Option<(u16, bool)> {
        let write_probe = Probe {
            method: write.method,
            path: write.path.clone(),
            entry: write.entry.clone(),
            stored_write: None,
            ..probe.clone()
        };
        let credential = self.credential_for(probe).ok()?;
        let value = format!("jss-benign-{}", self.canary.token);
        let plant = self.with_credential(
            &payload::benign_with_value(&write_probe, &value),
            credential.as_ref(),
        );
        let (_, write_status, cookies) = self.fetch_meta(&plant)?;
        let write_status = write_status?;
        if !(200..400).contains(&write_status) {
            return None;
        }

        let rotated = payload::session_cookie_pair(&cookies)
            .map(|pair| SessionCred::Cookie { pair })
            .or(credential);
        let read = self.with_credential(
            &Attempt {
                verb: probe.method.verb(&probe.entry),
                target: payload::fill_remaining(&probe.path, &[]),
                body: None,
                headers: Vec::new(),
                signal: Signal::InResponse,
            },
            rotated.as_ref(),
        );
        self.fetch_meta(&read)
            .and_then(|(body, status, _)| status.map(|status| (status, body.contains(&value))))
    }

    /// The status the route gives a plain `value` placed where a reflected-XSS payload rides, and
    /// whether it answers with an HTML page that shows the value, fetched without a browser: what a
    /// fix must keep serving. A page answered as `text/plain` or JSON shows nothing as HTML.
    pub fn reflected_benign(
        &self,
        probe: &super::plan::ReflectedXss,
        value: &str,
    ) -> Option<(u16, bool)> {
        if probe.in_browser.is_some() {
            return self.page_benign(probe, value);
        }
        let request = super::reflected::benign_request(probe, value);
        let output = self.drive(&self.page_request(probe, request)).ok()?;
        let body = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let (status, _) = parse_driver_meta(&stderr);
        let html = driver_content_type(&stderr).is_none_or(|kind| is_html_content_type(&kind));
        Some((status?, html && body.contains(value)))
    }

    /// The same for a page whose own code shows the value: the browser says what is in it. An address
    /// that the page navigates to shows nothing.
    fn page_benign(&self, probe: &super::plan::ReflectedXss, value: &str) -> Option<(u16, bool)> {
        let (target, _) = super::reflected::benign_request(probe, value);
        let (_, status, _) = self.fetch_meta(&self.page_request(probe, (target.clone(), None)))?;
        let browser = self.xss_browser.as_ref()?;
        let url = format!("{}{target}", self.origin_for_a_browser());
        let dom = docker_browser_capture(browser, &url).ok()?;
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] the page {url} with a harmless value: {}",
                tail(&dom, 20)
            );
        }
        let shows = probe.in_browser == Some(super::plan::BrowserSink::Html) && dom.contains(value);
        Some((status?, shows))
    }

    /// Where a browser on the app's network finds it.
    fn origin_for_a_browser(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}:{}", self.app, self.port_of_route())
    }

    /// A request for a page that shows the value: its target and its form, with the app's session.
    fn page_request(
        &self,
        probe: &super::plan::ReflectedXss,
        (target, body): (String, Option<super::reflected::ReflectedBody>),
    ) -> Attempt {
        // What is behind the `#` stays in the browser.
        let target = match (probe.in_browser, target.split_once('#')) {
            (Some(_), Some((sent, _))) => sent.to_owned(),
            _ => target,
        };
        let mut headers = self.reflected_session_headers(probe);
        if let Some(body) = &body {
            headers.push(("Content-Type".to_owned(), body.content_type.to_owned()));
        }
        Attempt {
            verb: probe.method.verb(&probe.entry),
            target,
            body: body.map(|body| body.text),
            headers,
            signal: Signal::InResponse,
        }
    }

    /// Binds this disposable session to the finding's exact source expression and relaunches the
    /// app with only that controller marker added.  The caller invokes this once, before any
    /// exploit request.  A failure is a skipped verification rather than permission to accept an
    /// effect from some other compatible sink on the route.
    ///
    /// An app whose image has the marker of `finding` already (see [`marks`]) goes on as it is.
    pub fn activate_sink(&mut self, finding: &jss_core::Finding) -> Result<(), String> {
        self.without_a_hit.take();
        self.sink_binding = self.marked_in_the_image(finding);
        self.marker_of_the_image = self.sink_binding.is_some();
        if let Some(binding) = &self.sink_binding {
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                eprintln!(
                    "[verify] exact-sink binding {}:{}:{} api={} in the image",
                    binding.file, binding.line, binding.col, binding.api
                );
            }
            self.named_inputs = finding.source.inputs.clone();
            self.await_port_of_route();
            return Ok(());
        }
        let Some((binding, marked)) = self.marker_of(finding)? else {
            return Ok(());
        };
        if binding.look.is_some() {
            self.plant_recorder();
        }
        self.relaunch_raw(&[(binding.file.clone(), marked)])?;
        self.sink_binding = Some(binding);
        Ok(())
    }

    /// The marker of `finding` that the app has had since its image was built.
    fn marked_in_the_image(
        &self,
        finding: &jss_core::Finding,
    ) -> Option<super::sink_binding::Binding> {
        let binding = self.marks.as_ref()?.binding(finding)?;
        let path = container_dir(std::path::Path::new(&binding.file))?;
        // A step of the build may have written the file anew.
        let there = self.exec(&self.app, &["cat", &path]).ok()?;
        let there = String::from_utf8_lossy(&there.stdout);
        if !there.contains(&binding.token) {
            return None;
        }
        // An app that runs what the compiler wrote may have been compiled while it was installed, before the
        // marks, or not at all with them.
        let runs = self.typescript.is_none() || self.compiled_with(&binding.token, &path);
        runs.then_some(binding)
    }

    /// What the build said of an app that listens, but was not built because of a mark.
    fn build_broken_by_a_mark(&self) -> Option<String> {
        let marks = self.marks.as_ref()?;
        let log = self.exec(&self.app, &["cat", BUILD_LOG]).ok()?;
        let log = String::from_utf8_lossy(&log.stdout).into_owned();
        marks.broke_the_build(&log).then_some(log)
    }

    /// Whether what runs in the app was made from code with `token` in it: a program that a compiler wrote.
    fn compiled_with(&self, token: &str, source: &str) -> bool {
        const LOOK: &str = "grep -rlF --include='*.js' --include='*.mjs' --include='*.cjs' \
             --exclude-dir=node_modules -- \"$1\" /app";
        let compiled = self.exec(&self.app, &["sh", "-c", LOOK, "sh", token]);
        let compiled = compiled.map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
        compiled.is_ok_and(|files| files.lines().any(|file| !file.is_empty() && file != source))
    }

    /// Whether the app can be built again where it runs, with its code as it is. The change of a fix is judged
    /// there. An app whose marker came with its image has not been built like that before: a build that needs
    /// more memory than it has, or a compiler that writes what the app does not run, would speak against
    /// every change, also the right one.
    pub fn builds_in_place_again(&mut self) -> Result<(), String> {
        let Some(mut own) = self.sink_binding.clone() else {
            return Ok(());
        };
        if !self.marker_of_the_image || !matches!(self.runtime, Runtime::Docker) {
            return Ok(());
        }
        let unchanged = [(own.file.clone(), self.original_file(&own.file)?)];
        if self.rebuild_for(&unchanged).is_none() {
            return Ok(());
        }
        // Another token than the one in the image: what still has that one was not built again.
        self.marker_of_the_image = false;
        let before = own.token.clone();
        own.token = format!("again-{}", before.trim_start_matches(marks::TOKEN));
        own.callback_url = self.canary.service_url_for_token(&own.token);
        let path = container_dir(std::path::Path::new(&own.file)).unwrap_or_default();
        let token = own.token.clone();
        self.sink_binding = Some(own);
        let compiled = self.typescript.is_some();
        // Whether nothing is left of what was built before.
        let again = |session: &mut Self| -> Result<bool, String> {
            session.relaunch_with_files_allowing_removed_sink(&unchanged, false)?;
            if compiled && !session.compiled_with(&token, &path) {
                return Err(
                    "a change of the source does not reach the program that runs".to_owned(),
                );
            }
            Ok(!compiled || !session.compiled_with(&before, &path))
        };
        let why = |error: String| format!("the app cannot be built again where it runs: {error}");
        // What an earlier finding of this app has shown.
        let known = || {
            BUILT_BY_IMAGE
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        self.built_by_image = known().contains(&self.identity);
        let by_the_compiler = again(self);
        if by_the_compiler == Ok(true) {
            return Ok(());
        }
        // The project may do more than its compiler does.
        if self.rebuild.is_some()
            && let Some(compiler) = self.typescript.take()
        {
            if again(self).is_ok() {
                return Ok(());
            }
            self.typescript = Some(compiler);
            if by_the_compiler.is_ok() {
                return again(self).map(|_| ()).map_err(why);
            }
        }
        // The build may need what the container has not: the network, for a font, or more memory.
        if by_the_compiler.is_err() && !self.built_by_image && self.clean_image.is_some() {
            self.built_by_image = true;
            if again(self).is_ok() {
                known().insert(self.identity.clone());
                return Ok(());
            }
            self.built_by_image = false;
        }
        by_the_compiler.map(|_| ()).map_err(why)
    }

    /// What the build of an app with marks said, when it speaks of an error.
    fn build_log(&self) -> Option<String> {
        let args = ["run", "--rm", "--network", "none", "--entrypoint", "cat"];
        let args = args.into_iter().chain([self.tag.as_str(), BUILD_LOG]);
        let log = docker(&args.collect::<Vec<_>>()).ok()?;
        let lower = log.to_ascii_lowercase();
        (lower.contains("error") || lower.contains("failed")).then_some(log)
    }

    /// The marker for the sink of `finding`, and its source with that in it. `None` for a sink that
    /// runs when the app starts, and never during a request.
    fn marker_of(
        &mut self,
        finding: &jss_core::Finding,
    ) -> Result<Option<(super::sink_binding::Binding, String)>, String> {
        if marks::configured_once(finding) {
            return Ok(None);
        }
        let token = format!("{}-sink-{}", self.canary.token, finding.fingerprint);
        let callback = self.canary.service_url_for_token(&token);
        let mut binding = super::sink_binding::Binding::for_finding(finding, token, callback);
        self.named_inputs = finding.source.inputs.clone();
        let looks = marks::looks(finding);
        binding.look = looks.then(|| super::arrives::Mark::of(&self.canary.token));
        let source = std::fs::read_to_string(self.root.join(&binding.file)).map_err(|error| {
            format!(
                "could not read {} for exact runtime binding: {error}",
                binding.file
            )
        })?;
        let instrumented = binding.instrument_original(&source)?;
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            let at = instrumented.find(&binding.token).unwrap_or(0);
            let start = instrumented[..at]
                .rfind('\n')
                .map_or(0, |newline| newline.saturating_add(1));
            let end = instrumented[at..]
                .find('\n')
                .map_or(instrumented.len(), |newline| at + newline);
            eprintln!(
                "[verify] exact-sink binding {}:{}:{} api={} source[{}]",
                binding.file,
                binding.line,
                binding.col,
                binding.api,
                instrumented[start..end]
                    .chars()
                    .take(800)
                    .collect::<String>()
            );
        }
        Ok(Some((binding, instrumented)))
    }

    /// Starts the app from its image again, with the settings that it has now, and marks the sink of
    /// the finding at hand in it. Its services go on, and keep what they have.
    fn start_anew(&mut self) -> Result<(), String> {
        remove_container(&self.app);
        self.own_page.borrow_mut().forget_token();
        self.note_other_process();
        self.note_restart();
        self.start_from_image()?;
        let Some(mut binding) = self.sink_binding.clone() else {
            return Ok(());
        };
        // The marker that its image has came with it.
        if self.marker_of_the_image {
            self.await_port_of_route();
            return Ok(());
        }
        if binding.look.is_some() {
            self.plant_recorder();
        }
        let source = std::fs::read_to_string(self.root.join(&binding.file))
            .map_err(|error| format!("could not read {} again: {error}", binding.file))?;
        let instrumented = binding.instrument_original(&source)?;
        self.relaunch_raw(&[(binding.file, instrumented)])
    }

    /// Puts the marker that also shows the arguments in the place of the one in the image. The app
    /// starts again right after; should the copy fail, the look sees nothing and the rest goes on.
    /// The local runtime has it from the start.
    fn plant_recorder(&self) {
        if !matches!(self.runtime, Runtime::Docker) {
            return;
        }
        let planted = tempfile::NamedTempFile::new().and_then(|staged| {
            std::fs::write(staged.path(), super::sink_binding::RECORDER_JS)?;
            // Readable by the app whatever uid it runs as: the copy keeps the staged file's mode.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(staged.path(), std::fs::Permissions::from_mode(0o644))?;
            }
            Ok(staged)
        });
        if let Ok(staged) = planted {
            let source = staged.path().display().to_string();
            let target = format!("{}:/jss-sink-binding.js", self.app);
            let _ = docker(&["cp", &source, &target]);
        }
    }

    /// Replaces each `(path, content)` (relative to the repository root), runs the app's build step
    /// again when it has one, relaunches the app and waits until it listens: the very app the
    /// finding reproduced against, now with a candidate change. Datastore sidecars keep running.
    ///
    /// Docker copies the files into the running container and restarts it; the checkout on disk is
    /// never touched. The local runtime runs the app from the checkout itself, so it writes the
    /// files there, remembering each original for [`Self::restore_files`] (and teardown).
    /// Relaunches a fix candidate that may intentionally replace the selected sink. The caller may
    /// opt into an uninstrumented changed file only after establishing a strong functional benign
    /// control; vulnerable controls and ordinary candidates remain strictly bound.
    pub fn relaunch_with_files_allowing_removed_sink(
        &mut self,
        files: &[(String, String)],
        allow_removed_sink: bool,
    ) -> Result<(), String> {
        let files = self.instrument_changed_sink(files, allow_removed_sink)?;
        self.relaunch_raw(&files)
    }

    /// Recreates stateful Docker sidecars while retaining the app image, source candidate and exact
    /// proof request. Fix causality needs this only when the original vulnerable request becomes
    /// one-shot because an earlier candidate trial inserted a row or consumed mutable state.
    ///
    /// Returns `Ok(false)` when there is no disposable sidecar state to reset or verification is
    /// local. Local services are intentionally never deleted here because their directories are
    /// host paths; the local runtime remains a consciously weaker, disposable-worker mode.
    pub fn reset_stateful_services(&mut self) -> Result<bool, String> {
        if !matches!(self.runtime, Runtime::Docker)
            || (self.db.is_none() && self.redis.is_none() && self.sql.is_empty())
        {
            return Ok(false);
        }

        docker(&["stop", "-t", "2", &self.app])
            .map_err(|error| format!("could not stop the app before resetting state: {error}"))?;
        if let Some(db) = &self.db {
            remove_container(db);
            self.mongo_shell.set(None);
        }
        if let Some(redis) = &self.redis {
            remove_container(redis);
        }
        for (container, _) in &self.sql {
            remove_container(container);
        }

        if self.db.is_some() {
            self.start_db()?;
            self.restore_db_dump();
        }
        if self.redis.is_some() {
            self.start_redis()?;
        }
        self.start_sql()?;
        docker(&["start", &self.app])
            .map_err(|error| format!("could not restart the app after resetting state: {error}"))?;
        self.port = self.wait_until_listening()?;
        self.note_other_process();
        self.await_port_of_route();
        self.seed_db();
        Ok(true)
    }

    /// Whether a request could not even be sent, because the one before it had ended the app: so many of
    /// them are sent again, to the app started anew. All that came after it was sent to nobody before.
    fn met_nobody(&self, output: &Output) -> bool {
        let again = self.started_again.get();
        let ended = again < MOST_STARTS
            && !output.status.success()
            && helper::says_it_has_ended(&String::from_utf8_lossy(&output.stderr));
        self.started_again.set(again + u32::from(ended));
        ended
    }

    /// An app that takes no more commands may count as running for a moment.
    fn await_the_end(&self) {
        const TURNS: u32 = 100;
        for _ in 0..TURNS {
            if !self.container_running(&self.app) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Starts the app when a request before has ended it. The next one would meet nobody: an attack that
    /// was proven looks repaired then, and a control that changes nothing says nothing.
    pub(super) fn stand_up(&self) {
        if !matches!(self.runtime, Runtime::Docker) {
            return;
        }
        // What nobody waits for may fail so long after the answer, and end the app.
        std::thread::sleep(by_pattern::AFTERWARDS);
        if self.container_running(&self.app) || docker(&["start", &self.app]).is_err() {
            return;
        }
        self.own_page.borrow_mut().forget_token();
        self.note_restart();
        let listens = self.wait_until_listening();
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!("[verify] a request had ended the app; started again: {listens:?}");
        }
    }

    fn relaunch_raw(&mut self, files: &[(String, String)]) -> Result<(), String> {
        // The app that starts now has given out no token yet.
        self.own_page.borrow_mut().forget_token();
        self.note_other_process();
        self.note_restart();
        match &self.runtime {
            Runtime::Docker => self.relaunch_docker(files),
            Runtime::Local { .. } => self.relaunch_local(files),
        }?;
        self.await_port_of_route();
        Ok(())
    }

    fn instrument_changed_sink(
        &self,
        files: &[(String, String)],
        allow_removed_sink: bool,
    ) -> Result<Vec<(String, String)>, String> {
        files
            .iter()
            .map(|(file, content)| {
                let content = match &self.sink_binding {
                    Some(binding) if binding.file == *file => {
                        let original = self.original_file(file).ok();
                        let original = original.as_deref().unwrap_or(content);
                        match binding.instrument_changed(original, content) {
                            Ok(instrumented) => instrumented,
                            Err(_)
                                if allow_removed_sink
                                    && !binding.is_present_changed(original, content) =>
                            {
                                content.clone()
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    _ => content.clone(),
                };
                Ok((file.clone(), content))
            })
            .collect()
    }

    /// The build step that makes `files` take effect: the project's TypeScript compiler when one
    /// of them is TypeScript and the app runs the compiler's output, otherwise the app's own build.
    fn rebuild_for(&self, files: &[(String, String)]) -> Option<Rebuild> {
        let typescript_change = files.iter().any(|(rel, _)| {
            [".ts", ".tsx", ".mts", ".cts"]
                .iter()
                .any(|ext| rel.ends_with(ext) && !rel.ends_with(".d.ts"))
        });
        match (&self.typescript, &self.rebuild) {
            (Some(typescript), _) if typescript_change => Some(Rebuild {
                workdir: typescript.workdir.clone(),
                command: TSC_COMMAND.to_owned(),
                typescript: Some(typescript.no_emit_on_error),
            }),
            (_, Some((workdir, command))) => Some(Rebuild {
                workdir: workdir.clone(),
                command: command.clone(),
                typescript: None,
            }),
            _ => None,
        }
    }

    /// The build step that makes `files` take effect, as a command for the root of a copy of the code.
    pub fn rebuild_step(&self, files: &[(String, String)]) -> Option<String> {
        let build = self.rebuild_for(files)?;
        let root = match &self.runtime {
            Runtime::Docker => std::path::Path::new("/app"),
            Runtime::Local { .. } => &self.root,
        };
        let folder = std::path::Path::new(&build.workdir)
            .strip_prefix(root)
            .ok()?;
        let folder = shell_quote(&format!("./{}", folder.display()));
        Some(format!("cd {folder} && {}", build.command))
    }

    /// The folder whose packages are installed for the app, from the root.
    pub fn installed(&self) -> &std::path::Path {
        &self.installed
    }

    /// How the app was started, for a test that has to do the same on another computer.
    pub fn launch(&self) -> Option<program::Launch> {
        let stdio = self.mcp_stdio.borrow().clone();
        let port = stdio.is_none().then_some(self.port);
        let command = stdio.or_else(|| serde_json::from_str(&self.start_command).ok())?;
        let given = self.rounds.as_ref().map(|rounds| &rounds.given);
        let asked = |setting: &RequiredEnv| {
            let mut own = self.base_env.iter();
            own.all(|other| other.name != setting.name)
                || given.is_some_and(|given| given.replaces(&setting.name))
        };
        let of_services = |name: &str| given.is_some_and(|given| given.is_address(name));
        let settings = self.settings.iter();
        let settings = settings.filter(|setting| !of_services(&setting.name));
        let settings = settings.map(|setting| Setting {
            name: setting.name.clone(),
            value: setting.value.clone(),
            folder: setting.directory,
            needed: asked(setting),
        });
        let sql = self.sql.iter().map(|(_, sidecar)| sidecar.kind.title());
        let services = [
            self.db.as_ref().map(|_| "MongoDB"),
            self.redis.as_ref().map(|_| "Redis"),
        ];
        let services = services.into_iter().flatten().chain(sql);
        let variables = [&self.db_env, &self.redis_env, &self.service_env];
        let variables = variables.into_iter().flatten().map(|(name, _)| name);
        let given = self.settings.iter().map(|setting| &setting.name);
        let variables = variables.chain(given.filter(|name| of_services(name)));
        let shell = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
        let variables = variables.filter(|name| name.chars().all(shell));
        Some(program::Launch {
            folder: self.app_folder.clone(),
            command,
            port,
            asked: self.port == self.asked_port,
            settings: settings.collect(),
            services: services.map(str::to_owned).collect(),
            variables: variables.cloned().collect(),
        })
    }

    /// Where the project's own tests run for this app.
    pub fn test_bench(&self) -> Bench {
        let Runtime::Local {
            home_dir, tool_dir, ..
        } = &self.runtime
        else {
            let clean = self.clean_image.as_ref().and_then(CleanImage::ready);
            return Bench::in_image(clean.unwrap_or(&self.tag), &self.network);
        };
        let build = self.rebuild_step(&[]);
        let build = build.or_else(|| self.rebuild_step(&self.overwritten));
        Bench::Local {
            packages: self.root.clone(),
            home: home_dir.to_path_buf(),
            tool_dir: tool_dir.as_deref().map(std::path::Path::to_path_buf),
            env: self.db_env.iter().chain(&self.redis_env).cloned().collect(),
            // As when the app was built, a type error does not stop the compiler from emitting.
            build: build.map(|build| format!("({build}) || true")),
        }
    }

    /// Stops the app that runs on this machine, so that the project's tests find its port free. The
    /// next relaunch starts it again. A container has its own ports.
    pub fn free_local_port(&self) {
        if let Runtime::Local { process, .. } = &self.runtime
            && let Some(mut app) = process.borrow_mut().take()
        {
            stop_local_process(&mut app);
        }
    }

    /// Starts the app again as it was, if [`Self::free_local_port`] stopped it.
    fn resume_local_app(&mut self) -> Result<(), String> {
        match &self.runtime {
            Runtime::Local { process, .. } if process.borrow().is_none() => {
                self.relaunch_local(&[])
            }
            _ => Ok(()),
        }
    }

    /// The change before may have been one that the app does not start with. Its container has ended then, and
    /// what comes next could not be built in it: it is started once more, with the app held back.
    fn hold_an_app_that_ended(&self) {
        if self.container_running(&self.app) {
            return;
        }
        let Ok(empty) = tempfile::NamedTempFile::new() else {
            return;
        };
        let to = format!("{}:{}", self.app, super::sink_binding::HOLD);
        if let Some(from) = empty.path().to_str()
            && docker(&["cp", from, &to]).is_ok()
        {
            let _ = docker(&["start", &self.app]);
        }
    }

    /// [`Self::relaunch_docker`] from an image that was made as the first one was, with these files.
    fn relaunch_from_its_own_image(&mut self, files: &[(String, String)]) -> Result<(), String> {
        let image = self.clean_image.as_ref();
        let image = image.ok_or_else(|| "the app has no image to begin with".to_owned())?;
        let tag = format!("{}{}", self.tag, runtime::OF_A_CHANGE);
        let steps = marks::written(files)?;
        remove_container(&self.app);
        let _ = docker(&["rmi", "-f", &tag]);
        image.build(&tag, &steps)?;
        let first = std::mem::replace(&mut self.tag, tag);
        let started = self.start_from_image();
        self.tag = first;
        started?;
        let log = self.exec(&self.app, &["cat", BUILD_LOG]);
        let log = log.map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
        match log {
            Ok(log) if log.contains(BUILD_FAILED) => Err(format!(
                "the app's build fails with it:\n{}",
                tail(&log, 20)
            )),
            _ => Ok(()),
        }
    }

    fn relaunch_docker(&mut self, files: &[(String, String)]) -> Result<(), String> {
        if self.built_by_image && !files.is_empty() {
            return self.relaunch_from_its_own_image(files);
        }
        for (rel, content) in files {
            let target = container_dir(std::path::Path::new(rel))
                .ok_or_else(|| format!("unsupported path `{rel}`"))?;
            let staged = tempfile::NamedTempFile::new()
                .map_err(|e| format!("could not stage {rel}: {e}"))?;
            std::fs::write(staged.path(), super::sink_binding::quieted(content))
                .map_err(|e| format!("could not stage {rel}: {e}"))?;
            // Readable by the app whatever uid it runs as: the copy keeps the staged file's mode.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(staged.path(), std::fs::Permissions::from_mode(0o644))
                    .map_err(|e| format!("could not stage {rel}: {e}"))?;
            }
            let source = staged
                .path()
                .to_str()
                .ok_or_else(|| format!("could not stage {rel}: non-UTF-8 temp path"))?;
            docker(&["cp", source, &format!("{}:{target}", self.app)])
                .map_err(|e| format!("could not copy {rel} into the app: {e}"))?;
        }
        if let Some(build) = self.rebuild_for(files) {
            let heap = match &self.runtime {
                Runtime::Docker => format!("{REBUILD_HEAP}; "),
                Runtime::Local { .. } => String::new(),
            };
            let command = format!(
                "rm -f {}; export JSS_BUILD=1; {heap}cd {} && {}",
                super::sink_binding::HOLD,
                shell_quote(&build.workdir),
                build.command
            );
            self.hold_an_app_that_ended();
            let output = self.exec(&self.app, &["sh", "-c", &command])?;
            let mut log = String::from_utf8_lossy(&output.stdout).into_owned();
            log.push_str(&String::from_utf8_lossy(&output.stderr));
            build.check(output.status.success(), &log)?;
        }
        docker(&["restart", "-t", "2", &self.app])
            .map_err(|e| format!("could not restart the app: {e}"))?;
        self.port = self.wait_until_listening()?;
        Ok(())
    }

    fn relaunch_local(&mut self, files: &[(String, String)]) -> Result<(), String> {
        let launch = self
            .local_launch
            .clone()
            .ok_or_else(|| "the app has not launched successfully yet".to_owned())?;
        for (rel, content) in files {
            let path = self.local_path(rel)?;
            if self.overwritten.iter().all(|(seen, _)| seen != rel) {
                let original = std::fs::read_to_string(&path)
                    .map_err(|e| format!("could not read {rel}: {e}"))?;
                self.overwritten.push((rel.clone(), original));
            }
            std::fs::write(&path, super::sink_binding::quieted(content))
                .map_err(|e| format!("could not write {rel}: {e}"))?;
        }
        if let (
            Some(build),
            Runtime::Local {
                tool_dir, home_dir, ..
            },
        ) = (self.rebuild_for(files), &self.runtime)
        {
            let mut command = Command::new("sh");
            isolate_local_command(&mut command, home_dir, tool_dir.as_deref())?;
            let output = command
                .args(["-c", &build.command])
                .current_dir(&build.workdir)
                .env("CI", "true")
                .output()
                .map_err(|e| format!("running the app's build step: {e}"))?;
            let mut log = String::from_utf8_lossy(&output.stdout).into_owned();
            log.push_str(&String::from_utf8_lossy(&output.stderr));
            build.check(output.status.success(), &log)?;
        }
        self.run_local_app(
            &launch.env,
            launch.stub_missing_modules,
            launch.mongodb_callback_promises,
            launch.next_development,
            &launch.scratch_dirs,
        )?;
        self.port = self.wait_until_listening()?;
        restore_local_read_canaries(&self.canary)?;
        Ok(())
    }

    /// The on-disk path of `rel` in the local checkout, refusing anything that would leave it.
    fn local_path(&self, rel: &str) -> Result<std::path::PathBuf, String> {
        let relative = std::path::Path::new(rel);
        if relative.is_absolute()
            || relative
                .components()
                .any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            return Err(format!("unsupported path `{rel}`"));
        }
        Ok(self.root.join(relative))
    }

    /// Repository content before this session added its exact-sink marker or tried a fix.
    pub fn original_file(&self, rel: &str) -> Result<String, String> {
        original_file_content(&self.root, &self.overwritten, rel)
    }

    /// Writes back every file the local runtime overwrote to try a change. Nothing to do for
    /// Docker, whose changes live only in the disposable container.
    pub fn restore_files(&mut self) -> Result<(), String> {
        let mut failures = Vec::new();
        for (rel, original) in std::mem::take(&mut self.overwritten) {
            let written = self
                .local_path(&rel)
                .and_then(|path| std::fs::write(path, &original).map_err(|e| e.to_string()));
            if let Err(error) = written {
                failures.push(format!("{rel}: {error}"));
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(format!("could not restore {}", failures.join(", ")))
        }
    }

    /// This session's private network name, unique per launch (see [`run_id`]). Test-only: proves
    /// a session was actually relaunched rather than reused, without depending on any other
    /// observable side effect.
    #[cfg(test)]
    pub(crate) fn network_name(&self) -> &str {
        &self.network
    }

    pub fn exercise(&mut self, probe: &Probe) -> Outcome {
        self.exercise_preferred(probe, None)
    }

    /// Exercise a probe while trying a previously proven anonymous oracle family first. This is a
    /// ranking hint only: the same bounded native matrix, sink binding and controls remain in force.
    pub fn exercise_preferred(
        &mut self,
        probe: &Probe,
        preferred_profile: Option<&str>,
    ) -> Outcome {
        self.exercise_with(probe, preferred_profile, wall::Wall::default())
    }

    fn exercise_with(
        &mut self,
        probe: &Probe,
        preferred_profile: Option<&str>,
        wall: wall::Wall,
    ) -> Outcome {
        *self.wall.borrow_mut() = wall;
        self.without_a_hit.take();
        self.driver_errors.borrow_mut().clear();
        self.driver_successes.set(0);
        self.proof_sink_hit.set(false);
        self.unbound_effect.set(false);
        *self.last_verified_attempt.borrow_mut() = None;
        *self.last_verified_read_oracle.borrow_mut() = None;
        *self.last_verified_sql.borrow_mut() = None;
        *self.command_quote.borrow_mut() = None;
        self.probe_setup.borrow_mut().clear();
        self.forget_refusals();
        if let Some(outcome) = self.route_is_nowhere() {
            return outcome;
        }
        self.prepare_probe_resources(probe);
        let mut outcome = self.exercise_once(probe, preferred_profile);
        if !matches!(outcome, Outcome::Verified { .. }) && self.configure_the_gate() {
            self.forget_refusals();
            self.wall.borrow_mut().again();
            self.without_a_hit.take();
            outcome = self.exercise_once(probe, preferred_profile);
        }
        // Behind a wall the rest of the list was not sent.
        let outcome = match outcome {
            Outcome::NotReproduced { .. } if self.wall.borrow().stands() => {
                Outcome::NotReproduced {
                    tried: self.wall.borrow().sent,
                }
            }
            outcome => outcome,
        };
        let outcome = qualify_driver_health(
            outcome,
            self.driver_errors.borrow().as_slice(),
            self.driver_successes.get(),
        );
        let outcome = self.qualify_gate(self.qualify_sink_binding(outcome));
        self.say_whose_record(self.attach_exact_command_transcript(outcome))
    }

    fn exercise_once(&mut self, probe: &Probe, preferred_profile: Option<&str>) -> Outcome {
        // An MCP probe is aimed at the endpoint found for its own hints and resolved against the
        // server's own tool list: the tool and argument the source did not settle, and the other
        // arguments the tool requires, come from its schema, one concrete pair at a time.
        if probe.method == Method::Mcp {
            match self.mcp_discover(probe) {
                Ok(discovery) => self.exercise_mcp(probe, &discovery),
                Err(reason) => Outcome::Skipped { reason },
            }
        } else {
            self.exercise_generic(probe, preferred_profile)
        }
    }

    /// Anonymous proof family of the exact request that verified, if the proof used one concrete
    /// generic attempt. Differential and protocol-specific oracles intentionally return `None`.
    pub fn verified_exploit_profile(&self, probe: &Probe) -> Option<&'static str> {
        self.last_verified_attempt
            .borrow()
            .as_ref()
            .and_then(|attempt| payload::attempt_profile(probe, attempt, &self.canary))
    }

    /// Whether putting `profile` first moved the exact winning request ahead of its position in the
    /// native matrix. This is stricter than asking whether the list changed anywhere: it proves the
    /// recipe accelerated the exploit that actually succeeded.
    pub fn exploit_preference_accelerated(&self, probe: &Probe, profile: &str) -> bool {
        let winning = self.last_verified_attempt.borrow();
        let Some(winning) = winning.as_ref() else {
            return false;
        };
        let same_shape = |attempt: &Attempt| {
            attempt.verb == winning.verb
                && attempt.target == winning.target
                && attempt.body == winning.body
                && attempt.signal == winning.signal
        };
        let native = payload::attempts(probe, &self.canary, self.nonce);
        let preferred = payload::attempts_preferred(probe, &self.canary, self.nonce, Some(profile));
        let native_position = native.iter().position(&same_shape);
        let preferred_position = preferred.iter().position(same_shape);
        matches!((native_position, preferred_position), (Some(native), Some(preferred)) if preferred < native)
    }

    /// Profile worth publishing from this winner. Profiles whose successful request was already in
    /// its native position are deliberately omitted so the public corpus cannot fill with no-op
    /// knowledge such as the ordinary first-choice SSRF callback.
    pub fn learnable_verified_exploit_profile(&self, probe: &Probe) -> Option<&'static str> {
        self.verified_exploit_profile(probe)
            .filter(|profile| self.exploit_preference_accelerated(probe, profile))
    }

    /// Replays the single request that established the current finding. A fixed candidate should
    /// usually be disproved in one request; rerunning hundreds of alternate routes and payloads is
    /// both slower and semantically weaker than checking the exact exploit. If the original proof
    /// used a multi-request differential oracle, no single attempt is recorded and the caller falls
    /// back to the full probe.
    /// A marker token unique to this replay. It extends the run's canary with `x<n>z`, so it never
    /// contains a probe token (`<canary>-<nonce>`) or another replay's token as a substring.
    fn fresh_replay_token(&self) -> String {
        let sequence = REPLAY_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("{}x{sequence}z", self.canary.token)
    }

    pub fn replay_verified_attempt(&mut self, probe: &Probe) -> Outcome {
        // A stored/second-order proof is not one request: it authenticates, writes the payload, may
        // receive a rotated session cookie, and only then reads the value through the sink. The
        // recorded winner is the final read request, whose credential belongs to the previous app
        // instance after a fix relaunch. Replaying that request alone would make every candidate
        // appear to stop the exploit. Rebuild the complete sequence instead.
        if probe.stored_write.is_some() {
            return self.exercise_with(probe, None, wall::Wall::off());
        }
        let attempt = self.last_verified_attempt.borrow().clone();
        let read_oracle = self.last_verified_read_oracle.borrow().clone();
        let sql = self.last_verified_sql.borrow().clone();
        if attempt.is_none() && read_oracle.is_none() && sql.is_none() {
            return self.exercise_with(probe, None, wall::Wall::off());
        }
        *self.wall.borrow_mut() = wall::Wall::off();
        self.driver_errors.borrow_mut().clear();
        self.driver_successes.set(0);
        self.proof_sink_hit.set(false);
        self.unbound_effect.set(false);
        self.probe_setup.borrow_mut().clear();
        self.prepare_probe_resources(probe);
        let outcome = match (sql, attempt, read_oracle) {
            (Some(winner), _, _) => self.replay_sql(&winner),
            (None, Some(attempt), _) => {
                // The retained request belongs to the app instance that established the proof.
                // Relaunching after a candidate commonly invalidates its cookie/JWT. Refresh only
                // the credential headers, keeping the method, target, body, and oracle identical.
                let attempt = match self.credential_for(probe) {
                    Ok(credential) => self.with_credential(&attempt, credential.as_ref()),
                    Err(outcome) => return *outcome,
                };
                // Each replay of a marker-proven exploit carries a token never sent before, so an
                // application that refuses a request it has already seen cannot make an unfixed
                // sink look blocked, or a restored vulnerable source look fixed.
                let attempt =
                    payload::with_fresh_service_token(&attempt, &self.fresh_replay_token())
                        .unwrap_or(attempt);
                match self.prepare_exact_replay_fixture(probe, &attempt, None) {
                    Ok(()) => {
                        self.stand_up();
                        match self.send(&attempt) {
                            Some(poc) => Outcome::Verified {
                                how: format!("{} {}", poc.method, poc.target),
                                poc,
                            },
                            None => Outcome::NotReproduced { tried: 1 },
                        }
                    }
                    Err(reason) => Outcome::Skipped { reason },
                }
            }
            (None, None, Some(oracle)) => {
                match self.prepare_exact_replay_fixture(probe, &oracle.present, Some(&oracle)) {
                    Ok(()) => match self.credential_for(probe) {
                        Ok(credential) => {
                            match self.try_read_oracle(&oracle, credential.as_ref()) {
                                Some(poc) => Outcome::Verified {
                                    how: format!("{} {}", poc.method, poc.target),
                                    poc,
                                },
                                None => Outcome::NotReproduced { tried: 3 },
                            }
                        }
                        Err(outcome) => *outcome,
                    },
                    Err(reason) => Outcome::Skipped { reason },
                }
            }
            (None, None, None) => unreachable!("checked above"),
        };
        let outcome = qualify_driver_health(
            outcome,
            self.driver_errors.borrow().as_slice(),
            self.driver_successes.get(),
        );
        self.qualify_sink_binding(outcome)
    }

    /// Whether shutting other clients out can be judged as a repair of this finding: a path read
    /// whose proof is the response itself (a file's bytes, a listing, a found/not-found
    /// differential), so the attacker must read that response. A request whose effect lands on the
    /// server (a write, an outbound request, code that runs) does its harm even when a browser
    /// sends it for a page that cannot read the answer.
    pub fn exposure_provable(&self, probe: &Probe) -> bool {
        // A signed-in read needs a page's credentialed request, which CORS treats differently
        // from the anonymous one this judges.
        if probe.class != jss_core::VulnClass::PathTraversal
            || probe.archive_upload
            || probe.stored_write.is_some()
            || probe.auth.is_some()
        {
            return false;
        }
        if self.last_verified_read_oracle.borrow().is_some() {
            return true;
        }
        self.last_verified_attempt
            .borrow()
            .as_ref()
            .is_some_and(|attempt| {
                matches!(
                    attempt.signal,
                    Signal::InResponse | Signal::ResponseContains(_)
                )
            })
    }

    /// [`Self::replay_verified_attempt`] sent from `vantage`. From a cross-origin page the exploit
    /// counts only when every response granted the page's origin, so the page could read it.
    pub fn replay_verified_attempt_from(&mut self, probe: &Probe, vantage: Vantage) -> Outcome {
        self.vantage.set(vantage);
        self.foreign_readable.set(true);
        let outcome = self.replay_verified_attempt(probe);
        self.vantage.set(Vantage::Local);
        match outcome {
            Outcome::Verified { .. }
                if vantage == Vantage::CrossOrigin && !self.foreign_readable.get() =>
            {
                Outcome::NotReproduced { tried: 1 }
            }
            outcome => outcome,
        }
    }

    /// Replays a path-read winner that climbed out with `..` segments as the same path written
    /// absolutely, with no `..` at all. A repair that only rejects `..` still opens the file when
    /// the route accepts an absolute path. The verified oracle is restored afterwards, so later
    /// sandwich controls keep replaying the reportable exploit. `None` when the winner did not
    /// climb, or the route cannot carry the absolute form.
    pub fn replay_absolute_read_variant(&mut self, probe: &Probe) -> Option<Outcome> {
        if probe.class != jss_core::VulnClass::PathTraversal || probe.archive_upload {
            return None;
        }
        let original = self.last_verified_read_oracle.borrow().clone()?;
        let variant = payload::absolute_read_variant(probe, &original)?;
        self.driver_errors.borrow_mut().clear();
        self.driver_successes.set(0);
        self.proof_sink_hit.set(false);
        self.unbound_effect.set(false);
        self.probe_setup.borrow_mut().clear();
        self.prepare_probe_resources(probe);
        let outcome =
            match self.prepare_exact_replay_fixture(probe, &variant.present, Some(&variant)) {
                Ok(()) => match self.credential_for(probe) {
                    Ok(credential) => match self.try_read_oracle(&variant, credential.as_ref()) {
                        Some(poc) => Outcome::Verified {
                            how: format!("{} {}", poc.method, poc.target),
                            poc,
                        },
                        None => Outcome::NotReproduced { tried: 3 },
                    },
                    Err(outcome) => *outcome,
                },
                Err(reason) => Outcome::Skipped { reason },
            };
        *self.last_verified_read_oracle.borrow_mut() = Some(original);
        let outcome = qualify_driver_health(
            outcome,
            self.driver_errors.borrow().as_slice(),
            self.driver_successes.get(),
        );
        Some(self.qualify_sink_binding(outcome))
    }

    /// Replays the verified exploit written each other way its class allows
    /// ([`payload::sibling_attempts`]): a repair must stop them all, not the one spelling that
    /// verified. The first sibling that reproduces is returned; None when the class has none. The
    /// original exact winner is restored so later controls keep replaying the reportable exploit.
    pub fn replay_sibling_attempts(&mut self, probe: &Probe) -> Option<Outcome> {
        if self.last_verified_sql.borrow().is_some() {
            return self.replay_sql_siblings();
        }
        let original = self.last_verified_attempt.borrow().clone()?;
        let mut in_place = probe.clone();
        if let Some(quote) = *self.command_quote.borrow() {
            in_place.cmd_quote = quote;
        }
        let siblings = payload::sibling_attempts(&in_place, &original, &self.canary);
        if siblings.is_empty() {
            return None;
        }
        let credential = match self.credential_for(probe) {
            Ok(credential) => credential,
            Err(outcome) => return Some(*outcome),
        };
        let tried = siblings.len();
        let mut outcome = Outcome::NotReproduced { tried };
        for sibling in siblings {
            let attempt = self.with_credential(&sibling, credential.as_ref());
            self.driver_errors.borrow_mut().clear();
            self.driver_successes.set(0);
            self.proof_sink_hit.set(false);
            self.unbound_effect.set(false);
            match self.prepare_exact_replay_fixture(probe, &attempt, None) {
                Ok(()) => {
                    if let Some(poc) = self.send(&attempt) {
                        outcome = Outcome::Verified {
                            how: format!("{} {}", poc.method, poc.target),
                            poc,
                        };
                        break;
                    }
                }
                Err(reason) => {
                    outcome = Outcome::Skipped { reason };
                    break;
                }
            }
        }
        *self.last_verified_attempt.borrow_mut() = Some(original);
        Some(self.qualify_sink_binding(outcome))
    }

    /// Replays an SSRF winner through a public-looking hostname that resolves to the private marker
    /// on the sandbox network. This catches fixes that reject only IP literals or local-looking host
    /// names while remaining vulnerable to DNS rebinding. The original exact winner is restored so
    /// later sandwich controls keep replaying the reportable exploit.
    pub fn replay_ssrf_rebinding_attempt(&mut self, probe: &Probe) -> Option<Outcome> {
        self.replay_ssrf_at(probe, |_, token| Some(format!("{SSRF_REBIND_URL}{token}")))
    }

    /// Replays the verified SSRF with its URL pointed at the marker's private address written as
    /// an IP literal. This is the bypass control for a fetch-only runtime (a Worker or edge
    /// function): it has no socket `lookup` hook to pin, and its egress cannot reach a private
    /// network through a public name, but a repair that blocks only the marker's host name, rather
    /// than private destinations, is still caught. Docker only, like the rebinding replay.
    pub fn replay_ssrf_private_literal_attempt(&mut self, probe: &Probe) -> Option<Outcome> {
        self.replay_ssrf_at(probe, |session, token| {
            let format = format!(
                "{{{{(index .NetworkSettings.Networks \"{}\").IPAddress}}}}",
                session.network
            );
            let address = docker(&["inspect", "-f", &format, &session.marker]).ok()?;
            let address = address.trim();
            address.parse::<std::net::Ipv4Addr>().ok()?;
            Some(format!("http://{address}/{token}"))
        })
    }

    /// Replays the verified SSRF through a public page that leads on to the marker, for the browser that
    /// an app drives: it follows by itself, after any check of the first address.
    pub fn replay_ssrf_redirect_attempt(&mut self, probe: &Probe) -> Option<Outcome> {
        self.page_browser.as_ref()?;
        self.replay_ssrf_at(probe, |session, token| {
            let address = session.canary.service_url_for_token(token);
            Some(page_browser::leading_on_to(&address))
        })
    }

    /// Replays the verified SSRF with the address that `at` gives for its token.
    fn replay_ssrf_at(
        &mut self,
        probe: &Probe,
        at: impl FnOnce(&Self, &str) -> Option<String>,
    ) -> Option<Outcome> {
        if probe.class != jss_core::VulnClass::Ssrf || !matches!(self.runtime, Runtime::Docker) {
            return None;
        }
        let original = self.last_verified_attempt.borrow().clone()?;
        let Signal::ServiceReached(token) = &original.signal else {
            return None;
        };
        let address = at(self, token)?;
        let attempt = payload::verified_ssrf_at(probe, &original, &self.canary, &address)?;
        let attempt = match self.credential_for(probe) {
            Ok(credential) => self.with_credential(&attempt, credential.as_ref()),
            Err(outcome) => return Some(*outcome),
        };
        self.driver_errors.borrow_mut().clear();
        self.driver_successes.set(0);
        self.proof_sink_hit.set(false);
        self.unbound_effect.set(false);
        let outcome = match self.prepare_exact_replay_fixture(probe, &attempt, None) {
            Ok(()) => match self.send(&attempt) {
                Some(poc) => Outcome::Verified {
                    how: format!("{} {}", poc.method, poc.target),
                    poc,
                },
                None => Outcome::NotReproduced { tried: 1 },
            },
            Err(reason) => Outcome::Skipped { reason },
        };
        *self.last_verified_attempt.borrow_mut() = Some(original);
        Some(self.qualify_sink_binding(outcome))
    }

    /// Re-establishes the verifier-owned filesystem precondition used by the exact winning proof.
    /// Candidate relaunches preserve the container, but an application may consume, replace or
    /// remove a fixture while handling an earlier request. Treating a missing fixture as a fixed
    /// exploit makes the source-change sandwich unsound, so an exact replay must both plant and
    /// observe its fixture before sending the request again.
    fn prepare_exact_replay_fixture(
        &self,
        probe: &Probe,
        attempt: &Attempt,
        read_oracle: Option<&payload::ReadOracle>,
    ) -> Result<(), String> {
        if let Signal::ResponseContains(expected) = &attempt.signal
            && let Some(nonce) = self.canary.listing_nonce(expected, self.nonce)
        {
            let subdirs = probe
                .appended_param
                .as_ref()
                .map(|param| param.values.as_slice())
                .unwrap_or(&[]);
            if subdirs.is_empty() {
                self.plant_listing_canary("", nonce)?;
            } else {
                for subdir in subdirs {
                    self.plant_listing_canary(subdir, nonce)?;
                }
            }
        }

        let Some(payload::ReadOracle {
            proof: payload::ReadOracleProof::CraftedFixture { effective_path, .. },
            ..
        }) = read_oracle
        else {
            return Ok(());
        };
        self.plant_read_fixture(effective_path)
    }

    /// Some evaluator routes operate on an existing resource and honestly reject an empty store.
    /// When the route and request field explicitly identify a query/expression evaluator, create one
    /// harmless code-backed resource at the parent collection first. This is performed only inside
    /// the disposable verifier sandbox and is included in the reported reproduction command.
    fn prepare_probe_resources(&self, probe: &Probe) {
        // A conventional worker registration route is the honest public prerequisite for endpoints
        // keyed by a worker id. Register a disposable manager (no project row required) so `{id}=1`
        // exists in a fresh SQL sidecar before the selected worker route is exercised.
        if probe.path.contains("/workers/{id}/") {
            let setup = Attempt {
                verb: "POST",
                target: "/worker/register".to_owned(),
                body: Some(
                    serde_json::json!({
                        "hostname": "jsspector",
                        "pid": 1,
                        "mode": "verification",
                        "type": "manager"
                    })
                    .to_string(),
                ),
                // Verification fills token-like environment variables with this same neutral
                // secret when an app expects them. Some local collectors consequently protect
                // their otherwise-public registration route with that token. Authenticate the
                // disposable registration with the verifier-owned value so the prerequisite is
                // created instead of silently recording a 401 response as setup.
                headers: vec![
                    (
                        "Authorization".to_owned(),
                        format!("Bearer {STRONG_FILLER_SECRET}"),
                    ),
                    ("Content-Type".to_owned(), "application/json".to_owned()),
                ],
                signal: Signal::InResponse,
            };
            let registered = self.fetch_meta(&setup);
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                let summary = registered
                    .as_ref()
                    .map(|(body, status, _)| (status, response_excerpt(body)));
                eprintln!("[verify] worker prerequisite response={summary:?}");
            }
            if registered
                .is_some_and(|(_, status, _)| status.is_some_and(|code| (200..300).contains(&code)))
            {
                self.probe_setup.borrow_mut().push(setup);
            } else if self.seed_worker_row() && std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                eprintln!("[verify] worker prerequisite seeded in disposable SQL sidecar");
            }
        }

        if probe.class != jss_core::VulnClass::CodeInjection {
            return;
        }
        let Entry::Body(Some(field)) = &probe.entry else {
            return;
        };
        if !matches!(field.as_str(), "expression" | "query") {
            return;
        }
        let Some(parent) = probe.path.strip_suffix("/query") else {
            return;
        };
        if parent.is_empty() {
            return;
        }
        let body = serde_json::json!({
            "id": "jsspector_probe",
            "name": "jsspector_probe",
            "prompt": "verification prerequisite",
            "code": "export default ({ brep }) => brep.box(1, 1, 1);"
        })
        .to_string();
        let setup = Attempt {
            verb: "POST",
            target: parent.to_owned(),
            body: Some(body),
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            signal: Signal::InResponse,
        };
        let created = self.fetch_meta(&setup);
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            let summary = created
                .as_ref()
                .map(|(body, status, _)| (status, response_excerpt(body)));
            eprintln!("[verify] evaluator prerequisite target={parent} response={summary:?}");
        }
        if created
            .is_some_and(|(_, status, _)| status.is_some_and(|code| (200..300).contains(&code)))
        {
            self.probe_setup.borrow_mut().push(setup);
        }
    }

    /// Seed the minimum conventional worker row when the application's own registration endpoint
    /// cannot run against its checked-in schema (for example, the route expects a migration that
    /// the repository's bootstrap omitted). The route under test only requires an existing id; this
    /// disposable row supplies that ordinary state without changing application code or bypassing
    /// its request authentication.
    fn seed_worker_row(&self) -> bool {
        for (container, sidecar) in &self.sql {
            let output = match sidecar.kind {
                super::services::SqlKind::Postgres => self.exec(
                    container,
                    &[
                        "env",
                        &format!("PGPASSWORD={}", sidecar.password),
                        "psql",
                        "-v",
                        "ON_ERROR_STOP=1",
                        "-U",
                        &sidecar.user,
                        "-d",
                        &sidecar.database,
                        "-c",
                        "INSERT INTO workers (id, hostname, pid, status) VALUES (1, 'jsspector', 1, 'idle') ON CONFLICT (id) DO NOTHING;",
                    ],
                ),
                super::services::SqlKind::Mysql => {
                    let mut args = vec![
                        "mysql".to_owned(),
                        "--protocol=tcp".to_owned(),
                        "-h".to_owned(),
                        "127.0.0.1".to_owned(),
                        "-u".to_owned(),
                        sidecar.user.clone(),
                    ];
                    if !sidecar.password.is_empty() {
                        args.push(format!("-p{}", sidecar.password));
                    }
                    args.extend([
                        sidecar.database.clone(),
                        "-e".to_owned(),
                        "INSERT IGNORE INTO workers (id, hostname, pid, status) VALUES (1, 'jsspector', 1, 'idle');".to_owned(),
                    ]);
                    let refs = args.iter().map(String::as_str).collect::<Vec<_>>();
                    self.exec(container, &refs)
                }
            };
            if output.is_ok_and(|result| result.status.success()) {
                return true;
            }
        }
        false
    }

    /// Differential oracles (SQL/NoSQL, traversal branch comparisons, and similar proofs) build
    /// their reproduction after several requests rather than through [`Self::send`]. Repeat the
    /// displayed positive command here so every HTTP proof has one common transcript contract.
    /// The transcript is accepted only when the command succeeds and the selected sink executes
    /// again during that exact command. Response-based oracles must also repeat the already proved
    /// positive response; state/callback oracles retain the sink-bound headers and body as context.
    fn attach_exact_command_transcript(&self, outcome: Outcome) -> Outcome {
        let Outcome::Verified { how, mut poc } = outcome else {
            return outcome;
        };
        if poc.output_safety.is_some()
            || !poc.command.contains("curl ")
            || matches!(poc.method.as_str(), "SOCKET" | "MCP" | "BROWSER")
        {
            return Outcome::Verified { how, poc };
        }

        let expected = poc.response.trim();
        let state_checkpoint = expected
            .is_empty()
            .then(|| self.nosql_state_checkpoint())
            .flatten();
        let marker_before = self.begin_sink_observation();
        let output = self.exec(&self.app, &["sh", "-c", &poc.command]);
        self.finish_sink_observation(marker_before);
        if let Some(checkpoint) = state_checkpoint {
            let _ = self.nosql_state_restore(&checkpoint);
        }
        let Ok(output) = output else {
            return Outcome::Verified { how, poc };
        };
        let stdout = String::from_utf8_lossy(&output.stdout);
        let response_body = if poc.command.contains("--include") {
            included_http_body(&stdout)
        } else {
            &stdout
        };
        // Database-state and callback oracles may prove the exploit without storing a response
        // body in `poc.response`. The displayed curl command is still valuable evidence: capture
        // its complete headers/body when it succeeds and reaches the bound sink. When an oracle
        // did store an expected response, retain the stronger equality-prefix check.
        let transcript_safety = transcript_output_safety(expected, response_body);
        let bound = self.sink_binding.is_none() || self.last_sink_hit.get();
        if output.status.success() && transcript_safety.is_some() && bound {
            poc.stdout = Some(stdout.into_owned());
            poc.stderr = Some(String::from_utf8_lossy(&output.stderr).into_owned());
            poc.exit_code = output.status.code();
            poc.output_safety = transcript_safety.map(str::to_owned);
        }
        Outcome::Verified { how, poc }
    }

    fn qualify_sink_binding(&self, outcome: Outcome) -> Outcome {
        let Some(binding) = &self.sink_binding else {
            return outcome;
        };
        match outcome {
            Outcome::Verified { how, mut poc } if self.proof_sink_hit.get() => {
                poc.evidence = format!("{}; {}", poc.evidence, binding.evidence());
                Outcome::Verified { how, poc }
            }
            Outcome::Verified { .. } if !self.proof_sink_hit.get() => Outcome::Skipped {
                reason: format!(
                    "an exploitation-shaped effect was observed, but the planned sink `{}:{}:{}` (`{}`) did not execute during that same request",
                    binding.file, binding.line, binding.col, binding.api
                ),
            },
            Outcome::NotReproduced { .. } if self.unbound_effect.get() => Outcome::Skipped {
                reason: format!(
                    "an exploitation-shaped effect was observed, but the planned sink `{}:{}:{}` (`{}`) did not execute during that same request",
                    binding.file, binding.line, binding.col, binding.api
                ),
            },
            other => other,
        }
    }

    fn accept_bound_effect(&self, effect: bool) -> bool {
        // An attack that worked is worth the whole wait for its marker.
        if effect && self.sink_binding.is_some() && !self.last_sink_hit.get() {
            self.finish_sink_observation(usize::MAX);
        }
        self.accept_bound_effect_with_hit(effect, self.last_sink_hit.get())
    }

    fn accept_bound_effect_with_hit(&self, effect: bool, hit: bool) -> bool {
        if !effect {
            return false;
        }
        if self.sink_binding.is_none() || hit {
            self.proof_sink_hit.set(true);
            true
        } else {
            self.unbound_effect.set(true);
            false
        }
    }

    /// Drives one concrete probe: every payload the class calls for, the oracles it needs, in the
    /// order that finds a reproduction soonest.
    fn exercise_generic(&mut self, probe: &Probe, preferred_profile: Option<&str>) -> Outcome {
        self.nonce += 1;
        // A second-order finding: the payload must be saved by a write request before the read
        // request named by `probe` loads it back into the sink. Checked first — the generic matrix
        // below assumes the one request that carries the payload is also the one that reaches the
        // sink, which does not hold here.
        if let Some(write) = &probe.stored_write {
            return self.exercise_stored(probe, write);
        }
        // Two accounts, and what one of them has: nothing of the requests below fits.
        if probe.class == jss_core::VulnClass::BrokenAccessControl {
            return self.exercise_ownership(probe);
        }
        let credential = match self.credential_for(probe) {
            Ok(credential) => credential,
            Err(outcome) => return *outcome,
        };
        let completed = self.completed(probe, credential.as_ref());
        let mut completed = self.by_the_input_that_arrives(completed, credential.as_ref());
        let probe = &completed;
        if probe.class == jss_core::VulnClass::NosqlInjection {
            let outcome = self.exercise_nosql(probe, credential.as_ref());
            if !matches!(outcome, Outcome::NotReproduced { .. }) {
                return outcome;
            }
            let by_pattern = self.nosql_by_pattern(probe, credential.as_ref());
            return by_pattern.unwrap_or(outcome);
        }
        if probe.class == jss_core::VulnClass::SqlInjection {
            return self.exercise_sql(probe, credential.as_ref());
        }
        if probe.class == jss_core::VulnClass::CodeInjection
            && probe.nosql_lookup
            && let Some(outcome) = self.exercise_filter_code(probe, credential.as_ref())
        {
            return outcome;
        }
        // A nested-write prototype-pollution sink cannot be proved by reflected content: the written
        // value is the handler's own, not attacker data, so observing input in the write proves only
        // reachability. Prove it instead by reading the injected property back off a *fresh* object
        // through the handler — a property that object never had until `__proto__` was written — with
        // the pre-pollution read and an unpolluted-key read as negative controls.
        if probe.class == jss_core::VulnClass::PrototypePollution {
            return match self.verify_proto_pollution(probe, credential.as_ref()) {
                Some(poc) => Outcome::Verified {
                    how: format!("{} {}", poc.method, poc.target),
                    poc,
                },
                None => Outcome::NotReproduced { tried: 1 },
            };
        }
        // A traversal sink that deletes its argument cannot be proved by reflected content — a
        // successful delete echoes nothing — and the generic climbing attempts would consume the
        // planted canary before any differential ran. Prove it directly: plant a filesystem entry
        // outside the base directory, drive the handler to remove it by traversal, and confirm it
        // disappeared while a sibling control entry planted alongside it survived.
        if probe.class == jss_core::VulnClass::PathTraversal && probe.removes {
            if let Some(poc) = self.verify_delete_oracle(probe, credential.as_ref()) {
                return Outcome::Verified {
                    how: format!("{} {}", poc.method, poc.target),
                    poc,
                };
            }
            // `fs.rename(from, to)`: the value may be where the entry goes.
            if !probe.creates {
                return Outcome::NotReproduced { tried: 1 };
            }
        }
        if probe.class == jss_core::VulnClass::PathTraversal && probe.archive_upload {
            return match self.verify_archive_create_oracle(probe, credential.as_ref()) {
                Some(poc) => Outcome::Verified {
                    how: format!("{} {}", poc.method, poc.target),
                    poc,
                },
                None => Outcome::NotReproduced { tried: 1 },
            };
        }
        // A traversal sink that creates its argument (`fs.mkdir`, `fs.writeFile`, an upload move)
        // cannot be proved by reflected content either — a successful create echoes nothing. Prove it
        // directly: plant an empty directory outside the base, drive the handler to create an entry
        // inside it by traversal, and confirm the directory became non-empty while a sibling control
        // directory planted alongside it stayed empty.
        if probe.class == jss_core::VulnClass::PathTraversal && probe.creates {
            if let Some(poc) = self.verify_create_oracle(probe, credential.as_ref()) {
                return Outcome::Verified {
                    how: format!("{} {}", poc.method, poc.target),
                    poc,
                };
            }
            // A read-modify-write handler (`fs.writeFile` after opening the same path) never creates a
            // brand-new leaf: it reads the target first, so the create differential cannot fire. Prove
            // it instead by overwriting an attacker-selected *existing* file outside the base, with an
            // untouched sibling control.
            if let Some(poc) = self.verify_overwrite_oracle(probe, credential.as_ref()) {
                return Outcome::Verified {
                    how: format!("{} {}", poc.method, poc.target),
                    poc,
                };
            }
            return Outcome::NotReproduced { tried: 1 };
        }
        if probe.class == jss_core::VulnClass::JwtForgery {
            completed.token_forge = self.forged_tokens(probe, credential.as_ref());
        }
        let in_place = self.paths_in_place(&mut completed, credential.as_ref());
        if let Some(Err(outcome)) = in_place {
            return outcome;
        }
        let probe = &completed;
        let base_attempts =
            payload::attempts_preferred(probe, &self.canary, self.nonce, preferred_profile);
        // A traversal *read* sink that appends a fixed segment after the tainted input reads
        // `<tainted-dir>/<suffix>`. Plant the canary file at that location so the climbing payloads,
        // completed by the handler's own appended segment, resolve to a real token file. A listing
        // sink is handled below: it needs a directory, not a file, at the appended segment.
        if probe.class == jss_core::VulnClass::PathTraversal
            && !probe.lists_dir
            && let Some(suffix) = &probe.read_suffix
        {
            self.plant_suffix_canary(suffix);
        }
        // A directory-listing traversal proves itself by a planted file name appearing in the
        // returned listing. Plant a token-named file inside the directory the handler enumerates:
        // under each accepted sibling value it appends from the route (`path.join(base, kind)`), so a
        // climb completed by an accepted slot value lands on a real planted directory; otherwise
        // directly in the climbed-to directory. The fixed-segment (`read_suffix`) case is planted as
        // a file above, only for a byte read — a listing sink reaches a planted value directory here.
        if probe.class == jss_core::VulnClass::PathTraversal && probe.lists_dir {
            match &probe.appended_param {
                Some(ap) => {
                    for value in &ap.values {
                        let _ = self.plant_listing_canary(value, self.nonce);
                    }
                }
                None => {
                    let _ = self.plant_listing_canary("", self.nonce);
                }
            }
        }
        // Try the three-leg read differential before the broad reflected-content payload matrix for
        // every anonymous traversal read. Besides being stronger evidence for a blind read, this
        // keeps URL-sourced sinks tractable: a renderer can expose many query fields, and trying the
        // full filename/encoding matrix for every field may perform hundreds of expensive renders
        // before reaching the one field connected to the sink. The oracle follows the mined query
        // fields in data-flow order and normally reaches that field in a handful of requests. If it
        // cannot distinguish the found and missing branches, the broad matrix remains the fallback.
        let read_oracle_tried_early =
            probe.class == jss_core::VulnClass::PathTraversal && !probe.lists_dir;
        if read_oracle_tried_early
            && let Some(poc) = self.verify_read_oracle(probe, credential.as_ref(), Some(false))
        {
            return Outcome::Verified {
                how: format!("{} {}", poc.method, poc.target),
                poc,
            };
        }
        let in_place = in_place.or_else(|| self.commands_in_place(probe, credential.as_ref()));
        // The look has seen the value arrive with the header that the first pass carries.
        let seen = in_place.is_some();
        let attempts = match in_place {
            Some(Ok(attempts)) => attempts,
            Some(Err(outcome)) => return outcome,
            None => {
                let base_attempts = match probe.class {
                    jss_core::VulnClass::PathTraversal => payload::each_ending_first(base_attempts),
                    _ => base_attempts,
                };
                self.credentialed_attempts(&base_attempts, credential.as_ref(), true)
            }
        };
        let tried = attempts.len();
        // First pass carries the synthetic forwarding header (rate-limit de-bucketing); if nothing
        // reproduces, retry once representing the request's true loopback origin (no forwarding
        // header). An app that gates its sink on genuine loopback trust — a management route that
        // treats any forwarding header as a remote proxy hop — refuses the de-bucketed request before
        // the sink, so the honest loopback request is the one that reaches it. The driver already
        // connects from loopback; this never grants access a non-loopback peer would be denied.
        // The forwarding-header retry is an HTTP idea: a socket.io event or MCP call has no such
        // header to drop, so a second pass would only repeat every request.
        let passes: &[bool] = if probe.method.is_remote_call() || seen {
            &[true]
        } else {
            &[true, false]
        };
        for &forward in passes {
            self.omit_forwarding.set(!forward);
            self.wall.borrow_mut().again();
            let mut response_controls: std::collections::BTreeMap<String, (Attempt, String)> =
                std::collections::BTreeMap::new();
            for attempt in &attempts {
                if let Some(poc) =
                    self.send_with_response_control(probe, attempt, &mut response_controls)
                {
                    self.omit_forwarding.set(false);
                    return Outcome::Verified {
                        how: format!("{} {}", poc.method, poc.target),
                        poc,
                    };
                }
            }
        }
        self.omit_forwarding.set(false);
        // Fallback for a read sink that consumes the planted file but never echoes it (the handler
        // reads it and then crashes or renders without reflecting its bytes): prove the traversal by
        // a differential file-found/not-found oracle instead of by content in the response. For the
        // common anonymous-read path, only the expensive extension matrix remains: focused
        // sensitive-file and crafted-canary candidates already ran before the broad payloads.
        let deferred_read_oracle = read_oracle_tried_early.then_some(true);
        // They all differ in the ending, and a word without one has arrived.
        if probe.class == jss_core::VulnClass::PathTraversal
            && !seen
            && let Some(poc) =
                self.verify_read_oracle(probe, credential.as_ref(), deferred_read_oracle)
        {
            return Outcome::Verified {
                how: format!("{} {}", poc.method, poc.target),
                poc,
            };
        }
        Outcome::NotReproduced { tried }
    }

    /// Mints and validates the real application session once, before any specialized oracle runs.
    /// Every leg of a differential is decorated from this same credential, so authentication cannot
    /// itself be the difference the oracle observes.
    fn credential_for(&self, probe: &Probe) -> Result<Option<SessionCred>, Box<Outcome>> {
        let Some(boot) = &probe.auth else {
            return Ok(self.session_when_asked(probe));
        };
        // A forgeable-token proof sends its own token; the app's session serves only its benign
        // control, so a route it cannot mint one for is still driven.
        if probe.class == jss_core::VulnClass::JwtForgery {
            let challenged = self.auth_challenge(std::slice::from_ref(&payload::benign(probe)));
            let session = challenged.then(|| self.obtain_session(boot)).flatten();
            return Ok(session.map(|(session, _)| session));
        }
        let mut anonymous = remedies::ordinary(payload::benign(probe));
        if probe.stored_write.is_some() {
            // For a second-order finding the probe describes the read request, while its `entry`
            // describes only where the earlier write stores the payload. The read itself has no
            // body. Sending the benign payload as a GET body can be rejected by the HTTP client
            // before it reaches the application's auth gate, hiding a genuine challenge.
            anonymous.body = None;
            anonymous
                .headers
                .retain(|(name, _)| !name.eq_ignore_ascii_case("content-type"));
        }
        let challenged = self.auth_challenge(std::slice::from_ref(&anonymous));
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] auth-precondition route-gate={} challenged={} login={:?} register={:?} cookie={}",
                boot.route_gate, challenged, boot.login_paths, boot.register_paths, boot.cookie
            );
        }
        // A route-level auth annotation describes the source deployment, not necessarily the
        // runtime selected for verification. Some packages ship an authenticated appliance start
        // mode and an explicitly open local/container start mode. Observe the concrete route before
        // requiring a session: if it does not challenge, drive it anonymously. Exact sink binding
        // still prevents an unrelated open response from becoming evidence.
        if boot.route_gate && !challenged {
            return Ok(None);
        }
        if boot.default_credentials && !challenged {
            return Ok(None);
        }
        if !challenged {
            // The handler reads the session itself and answers the same without one.
            let session = self.obtain_session(boot);
            return Ok(session.map(|(session, _)| session.sent_for(probe.class)));
        }
        let gate = self.pass_gate(probe, boot, &anonymous);
        let reason = match gate {
            ways_in::Gate::Open(session) => return Ok(Some(session)),
            _ if !boot.route_gate => {
                // The handler checks the session itself, and may have refused the harmless request for
                // another reason: the attack goes out with the account that the app took, if any. A
                // refusal is then no word about the gate, unless it names the role.
                let session = self.session_of_an_account(boot);
                if session.is_none() || matches!(gate, ways_in::Gate::WrongRole(true)) {
                    self.watch_refusals();
                }
                return Ok(session.map(|session| session.sent_for(probe.class)));
            }
            ways_in::Gate::WrongRole(_) => {
                "reaching it needs a role a self-registered account does not have; the session minted through the app's login route was refused on this route (HTTP 403)".to_owned()
            }
            ways_in::Gate::Shut(Some(status)) => format!(
                "reaching it needs user authentication; the session minted through the app's login route was refused on this route (HTTP {status})"
            ),
            ways_in::Gate::Shut(None) if boot.login_paths.is_empty() => {
                "reaching it needs user authentication, and the running application challenged the request but no login route was found to mint a session".to_owned()
            }
            ways_in::Gate::Shut(None) => format!(
                "reaching it needs user authentication; no session could be minted through the app's login route ({}), nor with what its operator has",
                boot.login_paths.join(", ")
            ),
        };
        Err(Box::new(Outcome::Skipped { reason }))
    }

    fn with_credential(&self, attempt: &Attempt, credential: Option<&SessionCred>) -> Attempt {
        // A forged token is the whole proof: the app's own session never rides along with it.
        if matches!(attempt.signal, Signal::ForgedTokenAccepted(_)) {
            return attempt.clone();
        }
        match credential {
            Some(SessionCred::Bearer {
                cookies,
                token,
                headers,
            }) => payload::with_session(attempt, cookies, token, headers),
            Some(SessionCred::Cookie { pair }) => payload::with_cookie(attempt, pair),
            Some(SessionCred::Value { headers, query }) => {
                ways_in::with_value(attempt, headers, query.as_ref())
            }
            None => attempt.clone(),
        }
    }

    fn credentialed_attempts(
        &self,
        attempts: &[Attempt],
        credential: Option<&SessionCred>,
        forms: bool,
    ) -> Vec<Attempt> {
        let mut decorated =
            Vec::with_capacity(attempts.len() * usize::from(forms).saturating_add(1));
        for attempt in attempts {
            let with = self.with_credential(attempt, credential);
            if forms
                && credential.is_some()
                && let Some(form) = payload::urlencoded_twin(&with)
            {
                decorated.push(form);
            }
            decorated.push(with);
        }
        decorated
    }

    /// Drives a second-order finding (see [`super::plan::Probe::stored_write`]): sends each payload
    /// through the request that saves it, then fetches the request named by `probe` itself and checks
    /// *that* response for the canary — the write's own response proves nothing, since the sink runs
    /// only when the stored value is read back. Both requests carry the same minted session when the
    /// finding is login-gated, since account fields can require one session to save and load.
    fn exercise_stored(&mut self, probe: &Probe, write: &super::plan::StoredWrite) -> Outcome {
        let write_probe = Probe {
            method: write.method,
            path: write.path.clone(),
            entry: write.entry.clone(),
            ..probe.clone()
        };
        let write_attempts = payload::attempts(&write_probe, &self.canary, self.nonce);
        let read_target = payload::fill_remaining(&probe.path, &[]);
        let read_verb = probe.method.verb(&probe.entry);
        let cred = match self.credential_for(probe) {
            Ok(credential) => credential,
            Err(outcome) => return *outcome,
        };
        let tried = write_attempts.len();
        for write_attempt in &write_attempts {
            let decorated_write = self.with_credential(write_attempt, cred.as_ref());
            let mut read_credential = cred.clone();
            for plant in std::iter::once(decorated_write.clone())
                .chain(payload::urlencoded_twin(&decorated_write))
            {
                // Plants the payload; its own response is not the oracle for a stored value.
                if let Some((_, status, cookies)) = self.fetch_meta(&plant)
                    && status.is_some_and(|code| (200..400).contains(&code))
                    && let Some(pair) = payload::session_cookie_pair(&cookies)
                {
                    // A profile/account write can rotate its session token. Carry the genuine
                    // replacement cookie into the read-back request, otherwise the application
                    // correctly rejects the old session before the stored value reaches the sink.
                    read_credential = Some(SessionCred::Cookie { pair });
                }
            }
            let read_attempt = self.with_credential(
                &Attempt {
                    verb: read_verb,
                    target: read_target.clone(),
                    body: None,
                    headers: Vec::new(),
                    signal: write_attempt.signal.clone(),
                },
                read_credential.as_ref(),
            );
            if let Some(mut poc) = self.send(&read_attempt) {
                let command =
                    stored_reproduction_command(&decorated_write, &read_attempt, self.port);
                let transcript = self.exact_http_transcript(&read_attempt, &command);
                poc.command = command;
                poc.body = marker_normalized(&decorated_write).1;
                poc.stdout = transcript
                    .as_ref()
                    .map(|output| String::from_utf8_lossy(&output.stdout).into_owned());
                poc.stderr = transcript
                    .as_ref()
                    .map(|output| String::from_utf8_lossy(&output.stderr).into_owned());
                poc.exit_code = transcript.as_ref().and_then(|output| output.status.code());
                poc.output_safety = transcript.map(|_| "oracle-proof".to_owned());
                poc.evidence = format!(
                    "{} (the payload was saved first by {} {})",
                    poc.evidence, decorated_write.verb, decorated_write.target
                );
                return Outcome::Verified {
                    how: format!("{} {}", poc.method, poc.target),
                    poc,
                };
            }
        }
        Outcome::NotReproduced { tried }
    }

    /// Drives a server-reflected XSS: the live app has already been launched, so request its route
    /// with each context-breakout canary placed in the tainted URL input, load the rendered response
    /// in a headless browser, and confirm the injected script executed by finding the value the canary
    /// computes at runtime (the product of two factors) in the final DOM. A reflection the app escapes
    /// never computes that product, so a hit is unambiguous execution — the same thing a victim's
    /// browser would do. Runs in the local browser runtime; Docker reflected-XSS is skipped with a
    /// reason.
    pub fn exercise_reflected_xss(&mut self, probe: &super::plan::ReflectedXss) -> Outcome {
        if let Some(outcome) = self.route_is_nowhere() {
            return outcome;
        }
        self.nonce += 1;
        self.proof_sink_hit.set(false);
        self.unbound_effect.set(false);
        // Where each attempt is loaded: the host's Chromium against the local app, or a browser
        // container on the Docker app's private network.
        let (executable, origin) = match &self.runtime {
            Runtime::Local { .. } => match local_browser_executable() {
                Some(executable) => (
                    Some(executable),
                    format!("http://127.0.0.1:{}", self.port_of_route()),
                ),
                None => {
                    return Outcome::Skipped {
                        reason:
                            "reflected XSS verification needs a Chromium/Chrome browser on the \
                                 host; none was found"
                                .to_owned(),
                    };
                }
            },
            Runtime::Docker => {
                if let Err(error) = self.ensure_xss_browser() {
                    return Outcome::Skipped {
                        reason: format!("the reflected-XSS browser could not start: {error}"),
                    };
                }
                (None, self.origin_for_a_browser())
            }
        };
        let attempts = super::reflected::reflected_xss_attempts(probe, self.nonce);
        let tried = attempts.len();
        // A route behind login is requested as an ordinary user, signed in through the app's own
        // registration and login routes; the browser carries that session.
        let session_headers = self.reflected_session_headers(probe);
        let verb = probe.method.verb(&probe.entry);
        let submits = verb != "GET" || !session_headers.is_empty();
        if submits && executable.is_some() {
            return Outcome::Skipped {
                reason: "a reflected XSS that needs a submitted body or a signed-in session is \
                         driven only in Docker, whose browser can send them"
                    .to_owned(),
            };
        }
        let helper_dir = std::env::temp_dir().join(format!("jss-reflected-{}", run_id()));
        if let Err(error) = std::fs::create_dir_all(&helper_dir) {
            return Outcome::Skipped {
                reason: format!("could not create the browser profile directory: {error}"),
            };
        }
        let mut outcome = Outcome::NotReproduced { tried };
        let mut failed_loads = 0usize;
        for attempt in &attempts {
            // The response is read first: a payload the server escapes or drops cannot execute,
            // so the browser opens only for one it returns as sent. A request that could not be
            // read at all still goes to the browser.
            let mut headers = session_headers.clone();
            if let Some(body) = &attempt.body {
                headers.push(("Content-Type".to_owned(), body.content_type.to_owned()));
            }
            let http = Attempt {
                verb,
                target: attempt.request_target.clone(),
                body: attempt.body.as_ref().map(|body| body.text.clone()),
                headers: headers.clone(),
                signal: Signal::InResponse,
            };
            // The payload must come back exactly as sent: escaping any of its markup or quote
            // characters is what keeps it from executing. What the page's own code writes, no
            // response shows.
            if probe.in_browser.is_none()
                && let Ok(output) = self.drive(&http)
                && !String::from_utf8_lossy(&output.stdout).contains(&attempt.payload)
            {
                continue;
            }
            let url = format!("{origin}{}", attempt.request_target);
            let request = submits.then(|| {
                serde_json::json!({
                    "method": verb,
                    "body": attempt.body.as_ref().map(|body| body.text.as_str()),
                    "contentType": attempt.body.as_ref().map(|body| body.content_type),
                    "headers": session_headers
                        .iter()
                        .map(|(name, value)| (name.clone(), serde_json::Value::String(value.clone())))
                        .collect::<serde_json::Map<_, _>>(),
                })
                .to_string()
            });
            let marker_before = self.begin_sink_observation();
            let loaded = match (&executable, &self.xss_browser) {
                (Some(executable), _) => run_local_browser_capture(executable, &url, &helper_dir),
                (None, Some(browser)) => {
                    docker_browser_capture_request(browser, &url, request.as_deref())
                }
                (None, None) => Err("no browser".to_owned()),
            };
            self.finish_sink_observation(marker_before);
            let dom = match loaded {
                Ok(dom) => dom,
                Err(error) => {
                    if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                        eprintln!("[verify] reflected-xss browser load {url} failed: {error}");
                    }
                    failed_loads += 1;
                    continue;
                }
            };
            let hit = dom.contains(&attempt.exec_token);
            if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
                eprintln!(
                    "[verify] reflected-xss {} payload={} token={} hit={hit}",
                    attempt.context, attempt.payload, attempt.exec_token
                );
            }
            if self.accept_bound_effect(hit) {
                let target = attempt.request_target.clone();
                let delivery = match &attempt.body {
                    Some(body) if body.content_type == "application/json" => {
                        " submitted as a JSON body (an attacker's page can send it only where the \
                         app accepts a cross-origin JSON request)"
                    }
                    Some(_) => " submitted as a form, as an auto-submitting form on any site would",
                    None => "",
                };
                let signed_in = if session_headers.is_empty() {
                    ""
                } else {
                    " for a signed-in ordinary user"
                };
                let command = match &attempt.body {
                    Some(body) => format!(
                        "curl -i -X {verb} -H {} --data {} {}",
                        shell_quote(&format!("Content-Type: {}", body.content_type)),
                        shell_quote(&body.text),
                        shell_quote(&format!("http://TARGET_HOST{target}"))
                    ),
                    None => format!(
                        "open {}",
                        shell_quote(&format!("http://TARGET_HOST{target}"))
                    ),
                };
                outcome = Outcome::Verified {
                    how: format!("browser load {target} ({}){delivery}", attempt.context),
                    poc: Reproduction {
                        command,
                        method: "BROWSER".to_owned(),
                        target,
                        headers: Vec::new(),
                        body: attempt.body.as_ref().map(|body| body.text.clone()),
                        evidence: if probe.in_browser.is_some() {
                            format!(
                                "a headless browser opened the application's own page at this \
                                 address, and its code put the payload `{}` into the document as \
                                 it is (context: {}): the script computed and wrote `{}` into the \
                                 page, which a page that cleans the value never does",
                                attempt.payload, attempt.context, attempt.exec_token
                            )
                        } else {
                            format!(
                                "a headless browser rendered the application's HTTP response{signed_in} \
                             and executed the reflected payload `{}` (context: {}){delivery}: the \
                             script computed and wrote `{}` into the page, which a correctly escaped \
                             reflection never does",
                                attempt.payload, attempt.context, attempt.exec_token
                            )
                        },
                        response: reflected_dom_excerpt(&dom, &attempt.exec_token),
                        stdout: None,
                        stderr: None,
                        exit_code: None,
                        output_safety: None,
                        controls: Vec::new(),
                    },
                };
                break;
            }
        }
        let _ = std::fs::remove_dir_all(&helper_dir);
        self.qualify_sink_binding(with_failed_loads(outcome, failed_loads, tried))
    }

    /// The headers of an ordinary user's session for a reflected-XSS route behind login, minted
    /// through the app's own routes; empty for an open route, or when no login answers.
    fn reflected_session_headers(
        &self,
        probe: &super::plan::ReflectedXss,
    ) -> Vec<(String, String)> {
        let Some(credential) = probe
            .auth
            .as_ref()
            .and_then(|boot| self.obtain_session(boot))
            .map(|(session, _)| session.sent_for(jss_core::VulnClass::Xss))
        else {
            return Vec::new();
        };
        let blank = Attempt {
            verb: "GET",
            target: String::new(),
            body: None,
            headers: Vec::new(),
            signal: Signal::InResponse,
        };
        self.with_credential(&blank, Some(&credential)).headers
    }

    /// The browser container for reflected-XSS probes, started once per session on the app's
    /// private network (it reaches the app by its container name).
    fn ensure_xss_browser(&mut self) -> Result<(), String> {
        if self.xss_browser.is_some() {
            return Ok(());
        }
        let tag = ensure_xss_browser_image()?;
        let name = format!("{}-xss-browser", self.app);
        docker(&[
            "run",
            "-d",
            "--name",
            &name,
            "--network",
            &self.network,
            "--security-opt",
            "no-new-privileges",
            "--shm-size",
            "512m",
            "--memory",
            "2g",
            "--entrypoint",
            "sleep",
            &tag,
            "infinity",
        ])?;
        self.xss_browser = Some(name);
        Ok(())
    }

    // Sink-specific differential oracles live in `sandbox/oracles.rs`.
    // Authentication bootstrap lives in `sandbox/auth.rs`.
    /// Runs one attempt through the driver of its transport — an HTTP request, a socket.io event or
    /// an MCP tool call — and returns the driver's output in the one shape every caller reads: the
    /// response body on stdout and the tagged `__JSS_META__` line on stderr (status, cookies,
    /// content type). The socket and MCP drivers synthesize a status from the call's outcome, so
    /// every oracle, differential and fix control built on a status or a body works over any of them.
    fn drive(&self, attempt: &Attempt) -> Result<Output, String> {
        let on_a_record = self.on_living_records(attempt);
        let attempt = on_a_record.as_ref().unwrap_or(attempt);
        // Asked before the CSRF token's cookies are added: anybody gets those, without an account.
        let signed = signed(attempt) || self.carries_a_value(attempt);
        let of_the_page = self.with_page_headers(attempt);
        let attempt = of_the_page.as_ref().unwrap_or(attempt);
        let with_token = self.with_form_token(attempt);
        let attempt = with_token.as_ref().unwrap_or(attempt);
        // Refused before any container exec, so the rest of a spent candidate's matrix drains at
        // once, and not counted as a transport failure: nothing went wrong on the wire.
        if super::probe_budget_refuses() {
            return Err("the candidate's probing time budget is spent".to_owned());
        }
        if self.wall.borrow().stands() {
            return Err("the app refused every request of the list with the same words".to_owned());
        }
        if self.stays_shut() {
            return Err("the app asks for a sign-in that this run has no way to".to_owned());
        }
        // Sign-up and sign-in are no requests of the finding: nobody asks whether they hit its sink.
        let observed = self.sink_binding.is_some() && !super::reach::is_aside();
        let http = !matches!(attempt.verb, "MCP" | "SOCKET");
        let marker_before = match &self.sink_binding {
            Some(binding) if observed && http => {
                self.last_sink_hit.set(false);
                self.binding_marker_count(binding)
            }
            _ if observed => self.begin_sink_observation(),
            _ => {
                self.last_sink_hit.set(false);
                0
            }
        };
        // A list of payloads can be more than a hundred requests long. When none of the first came to the sink,
        // the wait for it is the largest part of what the others take.
        let (without_a_hit, usual_answer) = self.without_a_hit.get();
        let looks = if without_a_hit < MANY_WITHOUT_A_HIT {
            LOOKS
        } else {
            FEW_LOOKS
        };
        let send = || {
            if let Some(left) = self.attempt_budget.get() {
                if left == 0 {
                    return Err("the request budget for this candidate is spent".to_owned());
                }
                self.attempt_budget.set(Some(left - 1));
            }
            match attempt.verb {
                "MCP" => {
                    let endpoint = self.mcp_endpoint_or_discover()?;
                    let arguments: serde_json::Value = attempt
                        .body
                        .as_deref()
                        .and_then(|body| serde_json::from_str(body).ok())
                        .unwrap_or_else(|| serde_json::json!({}));
                    let spec = serde_json::json!({
                        "mode": "call", "port": self.port, "tls": self.tls,
                        "endpoint": {"transport": endpoint.transport, "path": endpoint.path},
                        "tool": attempt.target, "arguments": arguments,
                    })
                    .to_string();
                    let output = self.exec(&self.app, &["node", "/jss-mcp-driver.js", &spec])?;
                    self.note_mcp_call(&output);
                    Ok(output)
                }
                "SOCKET" => {
                    let spec =
                        socket_spec(attempt, self.port, self.tls, self.socket_ack_wait(attempt));
                    let output = self.exec(&self.app, &["node", "/jss-socket-driver.js", &spec])?;
                    let (status, _) = parse_driver_meta(&String::from_utf8_lossy(&output.stderr));
                    if status == Some(204) {
                        self.socket_unacked
                            .borrow_mut()
                            .insert(attempt.target.clone());
                    }
                    Ok(output)
                }
                _ => {
                    let vantage = self.vantage.get();
                    // A browser adds no forwarding headers: its request reaches the app directly.
                    let forward = !self.omit_forwarding.get()
                        && matches!(vantage, Vantage::Local | Vantage::Remote);
                    let port = self.port_of_route();
                    let spec = request_spec(attempt, port, forward, self.tls);
                    let spec = with_vantage(&spec, vantage, port);
                    // One command for the request and for what it hit: each further call into the
                    // container costs more time than the request itself.
                    let output = if observed {
                        let request = observed_request(looks);
                        let binding = self.sink_binding.as_ref();
                        let token = binding.map_or("", |binding| binding.token.as_str());
                        self.exec(&self.app, &["sh", "-c", &request, "sh", &spec, token])?
                    } else {
                        self.exec(&self.app, &["node", "/jss-driver.js", &spec])?
                    };
                    if vantage == Vantage::CrossOrigin
                        && !grants_origin(
                            &String::from_utf8_lossy(&output.stderr),
                            &format!("http://{FOREIGN_HOST}"),
                        )
                    {
                        self.foreign_readable.set(false);
                    }
                    Ok(output)
                }
            }
        };
        let result = match send() {
            Ok(output) if self.met_nobody(&output) => {
                self.await_the_end();
                self.stand_up();
                send()
            }
            sent => sent,
        };
        match &result {
            Ok(output) if observed && http => {
                let written = String::from_utf8_lossy(&output.stderr);
                self.judge_sink_observation(marker_before, &written);
                let status = parse_driver_meta(&written).0;
                let answer = Some((status, output.stdout.len()));
                // Another answer than before: the app may have come further with this one.
                if looks < LOOKS && !self.last_sink_hit.get() && answer != usual_answer {
                    self.finish_sink_observation(marker_before);
                }
                let without_a_hit = if self.last_sink_hit.get() {
                    0
                } else {
                    without_a_hit.saturating_add(1)
                };
                self.without_a_hit.set((without_a_hit, answer));
                self.await_late_job(marker_before, status);
            }
            _ if observed => self.finish_sink_observation(marker_before),
            _ => {}
        }
        match &result {
            Ok(output) => {
                self.driver_successes
                    .set(self.driver_successes.get().saturating_add(1));
                super::emit_verify_progress("request_activity", None, None);
                let meta = String::from_utf8_lossy(&output.stderr);
                let (status, _) = parse_driver_meta(&meta);
                let step = super::reach::step_of(
                    status,
                    runtime::driver_header(&meta, "location").as_deref(),
                    &String::from_utf8_lossy(&output.stdout),
                    oracles::authentication_endpoint(&attempt.target),
                );
                if observed {
                    self.wall.borrow_mut().answered(
                        attempt,
                        status,
                        &String::from_utf8_lossy(&output.stdout),
                        self.last_sink_hit.get(),
                    );
                }
                let hit = self.last_sink_hit.get();
                super::reach::sent(step, status, signed, hit);
                super::reach::heard(
                    format!("{} {}", attempt.verb, attempt.target),
                    attempt.body.as_deref(),
                    step,
                    status,
                    &String::from_utf8_lossy(&output.stdout),
                    hit,
                );
                self.note_route(if hit {
                    super::reach::Step::Reached
                } else {
                    step
                });
                self.note_answer(step, status, hit, &output.stdout);
                if status.is_some_and(|status| (200..400).contains(&status)) {
                    super::emit_verify_progress("positive_evidence", None, Some("route_reachable"));
                }
            }
            Err(error) => {
                super::reach::sent(super::reach::Step::NoAnswer, None, signed, false);
                let mut errors = self.driver_errors.borrow_mut();
                if errors.len() < 5 {
                    errors.push(format!(
                        "{} {}: {}",
                        attempt.verb,
                        attempt.target,
                        error.chars().take(240).collect::<String>()
                    ));
                }
            }
        }
        result
    }

    fn begin_sink_observation(&self) -> usize {
        self.last_sink_hit.set(false);
        let Some(binding) = &self.sink_binding else {
            return 0;
        };
        let _ = self.exec(
            &self.app,
            &[
                "sh",
                "-c",
                &format!("rm -f {}", super::sink_binding::HIT_FILE),
            ],
        );
        self.binding_marker_count(binding)
    }

    fn finish_sink_observation(&self, marker_before: usize) {
        let Some(binding) = &self.sink_binding else {
            return;
        };
        let wait = await_sink_hit(LOOKS, "$1");
        let written = self
            .exec(&self.app, &["sh", "-c", &wait, "sh", &binding.token])
            .map(|output| String::from_utf8_lossy(&output.stderr).into_owned())
            .unwrap_or_default();
        self.judge_sink_observation(marker_before, &written);
    }

    /// Whether the request that just ran hit the marker: in the file that [`await_sink_hit`] read,
    /// or through the callback of code that runs where it cannot write that file.
    fn judge_sink_observation(&self, marker_before: usize, written: &str) {
        let Some(binding) = &self.sink_binding else {
            return;
        };
        let file_hit = written.lines().any(|line| {
            line.trim()
                .strip_prefix(SINK_HIT_TAG)
                .is_some_and(|token| token == binding.token)
        });
        if binding.look.is_some() {
            *self.last_look.borrow_mut() =
                super::arrives::calls(written, SINK_HIT_TAG, &binding.token);
        }
        if file_hit || self.binding_marker_count(binding) > marker_before {
            self.last_sink_hit.set(true);
            super::emit_verify_progress("positive_evidence", None, Some("sink_hit"));
        }
    }

    fn binding_marker_count(&self, binding: &super::sink_binding::Binding) -> usize {
        if matches!(self.runtime, Runtime::Docker)
            && let Some(count) = helper::count_at_the_marker(&self.app, &binding.token)
        {
            return count;
        }
        let logs = match &self.runtime {
            Runtime::Docker => Command::new("docker")
                .args(["logs", &self.marker])
                .output()
                .map(|output| {
                    let mut logs = String::from_utf8_lossy(&output.stdout).into_owned();
                    logs.push_str(&String::from_utf8_lossy(&output.stderr));
                    logs
                })
                .unwrap_or_default(),
            Runtime::Local { marker_log, .. } => {
                std::fs::read_to_string(marker_log).unwrap_or_default()
            }
        };
        logs.lines()
            .filter(|line| {
                line.split_once("MARKER ")
                    .and_then(|(_, payload)| serde_json::from_str::<MarkerHit>(payload.trim()).ok())
                    .is_some_and(|hit| hit.path.contains(&binding.token))
            })
            .count()
    }

    /// The endpoint MCP calls go to, discovering it with the conventional paths when no discovery
    /// has run yet (a concrete probe replayed cold, as a fix proof does after a relaunch).
    fn mcp_endpoint_or_discover(&self) -> Result<McpEndpoint, String> {
        if let Some(endpoint) = self.mcp_endpoint.borrow().clone() {
            return Ok(endpoint);
        }
        self.mcp_discover_paths(mcp::endpoint_paths(&[]))?;
        self.mcp_endpoint
            .borrow()
            .clone()
            .ok_or_else(|| "no MCP endpoint was discovered".to_owned())
    }

    /// Finds the MCP server a probe is about — at the paths its hints name, then the conventional
    /// ones — and reads its tools; the endpoint it found becomes the one calls are sent to.
    fn mcp_discover(&self, probe: &Probe) -> Result<McpDiscovery, String> {
        self.mcp_discover_paths(mcp::endpoint_paths(
            probe
                .mcp
                .as_ref()
                .map_or(&[][..], |hints| hints.endpoints.as_slice()),
        ))
    }

    /// Finds the MCP server at `paths` and reads its tools, once per set of paths; the endpoint it
    /// found becomes the one calls are sent to.
    fn mcp_discover_paths(&self, paths: Vec<String>) -> Result<McpDiscovery, String> {
        self.mcp_bridge_ready()?;
        let key = paths.join(",");
        let cached = self.mcp_discovery.borrow().get(&key).cloned();
        let found = match cached {
            Some(found) => found,
            None => {
                let spec = serde_json::json!({
                    "mode": "discover", "port": self.port, "tls": self.tls, "paths": paths,
                })
                .to_string();
                let output = self.exec(&self.app, &["node", "/jss-mcp-driver.js", &spec])?;
                let (status, _) = parse_driver_meta(&String::from_utf8_lossy(&output.stderr));
                let found = mcp::parse_discovery(&String::from_utf8_lossy(&output.stdout), status);
                self.mcp_discovery.borrow_mut().insert(key, found.clone());
                found
            }
        };
        if let Ok(discovery) = &found {
            *self.mcp_endpoint.borrow_mut() = Some(McpEndpoint {
                transport: discovery.transport.clone(),
                path: discovery.path.clone(),
                stdio: self.mcp_stdio.borrow().clone(),
            });
        }
        found
    }

    /// For a session launched through the stdio bridge: waits until the bridge has tried its candidate
    /// commands and says which started the server (kept for the reproduction), or why none did. A
    /// session that is the app itself has nothing to wait for.
    fn mcp_bridge_ready(&self) -> Result<(), String> {
        if !self.stdio_bridge || self.mcp_stdio.borrow().is_some() {
            return Ok(());
        }
        let spec = serde_json::json!({
            "mode": "bridge", "port": self.port, "tls": self.tls, "waitMs": 150_000,
        })
        .to_string();
        let output = self.exec(&self.app, &["node", "/jss-mcp-driver.js", &spec])?;
        let report = String::from_utf8_lossy(&output.stdout).into_owned();
        let command = mcp::parse_bridge(&report).inspect_err(|_| {
            self.bridge_report.replace(report);
        })?;
        *self.mcp_stdio.borrow_mut() = Some(command);
        Ok(())
    }

    /// Counts an MCP call's outcome toward the candidate being tried: a call the tool's input
    /// schema rejected (status 422) never reached the handler, which no verdict may mistake for the
    /// handler having been tried.
    fn note_mcp_call(&self, output: &Output) {
        let (status, _) = parse_driver_meta(&String::from_utf8_lossy(&output.stderr));
        let mut calls = self.mcp_calls.borrow_mut();
        calls.total += 1;
        if status == Some(422) {
            calls.rejected += 1;
            if calls.first_rejection.is_none() {
                let text = String::from_utf8_lossy(&output.stdout);
                calls.first_rejection = Some(text.trim().chars().take(200).collect());
            }
        }
    }

    /// The concrete (tool, argument) probe the last MCP exercise verified.
    pub fn resolved_mcp_probe(&self) -> Option<Probe> {
        self.mcp_resolved.borrow().clone()
    }

    /// Drives an MCP finding whose tool or argument is not known yet: finds the server, reads its
    /// tools, and tries each (tool, argument) pair that could carry the payload — the finding's own
    /// tool first when it names one — with a bounded number of requests each, so a server of a
    /// hundred tools is not hammered for the one the finding is about. Only a candidate that really
    /// ran its payloads counts as not reproduced: one whose schema rejected every payload, or whose
    /// budget ran out first, was not tested and is reported as skipped, with the reason.
    fn exercise_mcp(&mut self, probe: &Probe, discovery: &McpDiscovery) -> Outcome {
        *self.mcp_resolved.borrow_mut() = None;
        let candidates = match mcp::candidates(probe, &discovery.tools) {
            Ok(candidates) => candidates,
            Err(reason) => return Outcome::Skipped { reason },
        };
        let (mut tried, mut tested) = (0usize, false);
        let mut why: Option<String> = None;
        for (turn, candidate) in candidates.into_iter().enumerate() {
            // The app may have written over the marker files in a tool that was tried before.
            if turn > 0 && probe.class == jss_core::VulnClass::PathTraversal {
                let _ = self.exec(&self.app, &["sh", "-c", &marker_files(&self.canary)]);
            }
            let candidate = self.completed_call(&candidate, &discovery.tools);
            self.attempt_budget.set(Some(mcp::ATTEMPTS_PER_CANDIDATE));
            *self.mcp_calls.borrow_mut() = McpCalls::default();
            let outcome = self.exercise_generic(&candidate, None);
            let spent = self.attempt_budget.get() == Some(0);
            self.attempt_budget.set(None);
            let calls = std::mem::take(&mut *self.mcp_calls.borrow_mut());
            match outcome {
                Outcome::Verified { .. } => {
                    *self.mcp_resolved.borrow_mut() = Some(candidate);
                    return outcome;
                }
                Outcome::NotReproduced { tried: n } => {
                    tried += n;
                    if calls.total > 0 && calls.rejected == calls.total {
                        why.get_or_insert(format!(
                            "the tool's input schema rejected every payload: {}",
                            calls.first_rejection.unwrap_or_default()
                        ));
                    } else if spent {
                        why.get_or_insert(format!(
                            "the request budget ({}) ran out before `{}` was fully tried",
                            mcp::ATTEMPTS_PER_CANDIDATE,
                            candidate.path
                        ));
                    } else {
                        tested = true;
                    }
                }
                Outcome::Skipped { reason } => {
                    why.get_or_insert(reason);
                }
            }
        }
        match (tested, why) {
            (false, Some(reason)) => Outcome::Skipped { reason },
            _ => Outcome::NotReproduced { tried },
        }
    }

    /// The command that reproduces `attempt` in a report: plain `curl` for an HTTP request, and for
    /// a socket.io event or an MCP call the client that speaks its protocol.
    fn poc_command(&self, attempt: &Attempt) -> String {
        let port = self.port_of_route();
        let sent = self.with_page_headers(attempt);
        let attempt = sent.as_ref().unwrap_or(attempt);
        reproduction_command(attempt, self.mcp_endpoint.borrow().as_ref(), port)
    }

    /// The same with the marker as it was sent, for a transcript of the very request.
    fn literal_command(&self, attempt: &Attempt) -> String {
        let sent = self.with_page_headers(attempt);
        literal_reproduction_command(sent.as_ref().unwrap_or(attempt), self.port_of_route())
    }

    /// How long a socket.io emit waits for its ack. An event the handler never acks gives nothing to
    /// wait for, so once one such emit was seen the rest of that event's probes wait only long enough
    /// for their proof signal. A file write is synchronous; a callback started with `fetch` is not,
    /// so it gets a bounded second to reach the marker before the driver returns.
    fn socket_ack_wait(&self, attempt: &Attempt) -> u64 {
        if self.socket_unacked.borrow().contains(&attempt.target) {
            if attempt.signal.service_token().is_some() {
                1000
            } else {
                150
            }
        } else {
            3000
        }
    }

    /// Runs one request through the driver and returns its body, status and `Set-Cookie` headers,
    /// read from the driver's tagged metadata line.
    fn fetch_meta(&self, attempt: &Attempt) -> Option<(String, Option<u16>, Vec<String>)> {
        let output = self.drive(attempt).ok()?;
        let body = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let (status, cookies) = parse_driver_meta(&stderr);
        Some((body, status, cookies))
    }

    fn fetch(&self, attempt: &Attempt) -> Option<String> {
        let output = self.drive(attempt).ok()?;
        let body = String::from_utf8_lossy(&output.stdout).into_owned();
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            let request_body = attempt.body.as_deref();
            let response = response_excerpt(&body);
            let target = &attempt.target;
            let stderr = String::from_utf8_lossy(&output.stderr);
            let empty_response_logs = if !body.is_empty() {
                String::new()
            } else {
                format!(" app-logs[{}]", self.tail_logs(&self.app))
            };
            eprintln!(
                "[verify] {} {} request-body={:?} -> status {:?} stderr[{}] body[{}]{}",
                attempt.verb,
                target,
                request_body,
                output.status.code(),
                stderr.trim(),
                response,
                empty_response_logs
            );
        }
        Some(body)
    }

    /// A fixed response substring is not proof when the harmless form of the same route already
    /// contains it. This matters for `/etc/passwd` traversal and reflected `id` command proofs: a
    /// static/demo response must not be mistaken for execution. Out-of-band and secret-token
    /// signals are already self-authenticating and do not need this extra request.
    fn send_with_response_control(
        &self,
        probe: &Probe,
        attempt: &Attempt,
        cached: &mut std::collections::BTreeMap<String, (Attempt, String)>,
    ) -> Option<Reproduction> {
        // An XXE control mirrors the request it checks: a raw document must keep the content type
        // that request used, so each content type gets its own control.
        let xxe_twin = (probe.class == jss_core::VulnClass::Xxe)
            .then(|| payload::benign_from_verified_xxe(attempt))
            .flatten();
        let control = match attempt.signal.expected_response_text() {
            Some(expected) => {
                let key = match &xxe_twin {
                    Some(twin) => format!("{expected}\u{0}{:?}{:?}", twin.headers, twin.body),
                    None => expected.to_owned(),
                };
                if !cached.contains_key(&key) {
                    let control = xxe_twin
                        .clone()
                        .unwrap_or_else(|| payload::response_control(probe));
                    let control = self.through_the_same_gate(attempt, control);
                    let response = self.fetch_negative_control(&control)?;
                    cached.insert(key.clone(), (control, response));
                }
                let (control, response) = cached.get(&key)?;
                if payload::contains_proof_text(response, expected) {
                    return None;
                }
                Some((control, response))
            }
            None => None,
        };
        let mut reproduction = self.send(attempt)?;
        if let Some((attempt, response)) = control {
            reproduction.controls.push(control_observation(
                "harmless input did not contain the proof substring",
                attempt,
                response,
            ));
        }
        Some(reproduction)
    }

    /// Drives a controller-owned negative control without charging it to the candidate's payload
    /// budget or MCP schema statistics. It is still a real request, and [`Self::drive`] still records
    /// transport success/failure: a failed control makes a negative verdict inconclusive. Keeping it
    /// out of `mcp_calls` is essential because an accepted harmless input must not hide that every
    /// exploit payload was rejected by the tool's schema.
    fn fetch_negative_control(&self, attempt: &Attempt) -> Option<String> {
        let budget = self.attempt_budget.replace(None);
        let calls = std::mem::take(&mut *self.mcp_calls.borrow_mut());
        let response = self.fetch(attempt);
        *self.mcp_calls.borrow_mut() = calls;
        self.attempt_budget.set(budget);
        response
    }

    /// Sends one request from inside the app container and checks its signal.
    fn send(&self, attempt: &Attempt) -> Option<Reproduction> {
        // Refused before the marker read and file cleanup below, not only in `drive`: those are
        // container calls too, and a spent SSRF matrix of hundreds of payloads paying one each
        // outlasted the watchdog's margin.
        if super::probe_budget_refuses() || self.wall.borrow().stands() || self.stays_shut() {
            return None;
        }
        // A write that completed a model's required fields is sent again with fresh values: a
        // replay must not collide with the record its earlier run stored (a unique email).
        let renewed;
        let attempt = match (&attempt.signal, learned_nonce(attempt)) {
            (Signal::PersistedFields { .. }, Some(old)) => {
                let new = fresh_nonce();
                renewed = Attempt {
                    target: attempt.target.replace(&old, &new),
                    body: attempt.body.as_ref().map(|body| body.replace(&old, &new)),
                    ..attempt.clone()
                };
                &renewed
            }
            _ => attempt,
        };
        // A proof shows the request as it was sent.
        let on_a_record = self.on_living_records(attempt);
        let attempt = on_a_record.as_ref().unwrap_or(attempt);
        // Effect oracles are stateful. A fix replay must prove that *this* request produced a new
        // effect, not reuse the file/marker record left by the original exploit.
        let marker_before = attempt
            .signal
            .service_token()
            .map(|token| marker_hit_count(&self.tail_logs(&self.marker), token))
            .unwrap_or_default();
        if let Signal::FileWritten(path) = &attempt.signal {
            let _ = self.exec(&self.app, &["rm", "-f", path]);
        }
        let output = match self.drive(attempt) {
            Ok(output) => output,
            Err(_) => return None,
        };
        let body = String::from_utf8_lossy(&output.stdout);
        if !body.contains(&self.canary.token)
            && payload::response_contains_canary(&body, &self.canary.token)
        {
            super::emit_verify_progress("positive_evidence", None, Some("canary_partial"));
        }
        let mut captured_command_output = None;
        let reproduced = match &attempt.signal {
            Signal::InResponse
            | Signal::ResponseContains(_)
            | Signal::Base64FileRead { .. }
            | Signal::ComputedResponse { .. } => {
                payload::reproduced(attempt, &self.canary, &body, false, false)
            }
            Signal::FileWritten(path) => {
                let exists = self
                    .exec(&self.app, &["test", "-f", path])
                    .map(|o| o.status.success())
                    .unwrap_or(false);
                payload::reproduced(attempt, &self.canary, &body, exists, false)
            }
            Signal::ServiceReached(token) => {
                let local_reached = self.asked_for(token, marker_before);
                if local_reached {
                    // The isolated marker hit is the exploitation proof. Mirroring that hit to
                    // the public callback only records metadata; a transient callback/API failure
                    // must not turn a reproduced vulnerability into a false negative.
                    self.relay_public_callback(token);
                }
                let public_reached = !local_reached
                    && self
                        .canary
                        .callback_host()
                        .is_some_and(|host| attempt_mentions_host(attempt, host))
                    && self.public_callback_reached(token);
                let reached = local_reached || public_reached;
                payload::reproduced(attempt, &self.canary, &body, false, reached)
            }
            Signal::RedirectsTo(_) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let headers = redirect_headers(&stderr);
                payload::reproduced(attempt, &self.canary, &headers, false, false)
            }
            Signal::CrossOriginCredentialed(_) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let headers = cross_origin_headers(&stderr);
                payload::reproduced(attempt, &self.canary, &headers, false, false)
            }
            Signal::PersistedFields { unknown } => {
                // A model that requires fields the route never names (`User.name cannot be null`):
                // send them too, then judge the write that was accepted.
                if let Some(completed) = with_missing_fields(attempt, &body) {
                    return self.send(&completed);
                }
                self.persisted_fields(attempt, unknown, &body)
            }
            Signal::ServedUpload { name, marker } => {
                let (status, _) = parse_driver_meta(&String::from_utf8_lossy(&output.stderr));
                let hit = self.sink_binding.as_ref().map(|_| self.last_sink_hit.get());
                let worth = self
                    .wall
                    .borrow_mut()
                    .worth_a_search(attempt, status, &body, hit);
                worth && self.served_upload(attempt, name, marker, &body)
            }
            Signal::ForgedTokenAccepted(token) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let (status, _) = parse_driver_meta(&stderr);
                self.forged_token_accepted(attempt, token, status, &body)
            }
            Signal::InheritedMember { absent } => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                let (status, _) = parse_driver_meta(&stderr);
                self.inherited_member_reached(attempt, absent, status, &body)
            }
            Signal::SlowResponse { min_ms, literal } => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                match slow_response(&stderr, *min_ms) {
                    Some(attack) => self.slow_only_for_pattern(attempt, literal, *min_ms, attack),
                    None => false,
                }
            }
            Signal::CommandOutputReached(token) => {
                captured_command_output = self.command_output(token, marker_before);
                if captured_command_output.is_some() {
                    self.relay_public_callback(token);
                }
                payload::reproduced(
                    attempt,
                    &self.canary,
                    &body,
                    false,
                    captured_command_output.is_some(),
                )
            }
        };
        let reproduced = self.accept_bound_effect(reproduced);
        // `JSS_VERIFY_DEBUG=1` prints each request, its response, and the proof decision, to
        // diagnose whether a request reached the sink but failed to satisfy the intended oracle.
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            let request_body = attempt.body.as_deref();
            let response = response_excerpt(&body);
            let target = &attempt.target;
            let stderr = String::from_utf8_lossy(&output.stderr);
            let signal = match &attempt.signal {
                Signal::InResponse => "canary-in-response",
                Signal::ResponseContains(_) => "expected-substring-in-response",
                Signal::Base64FileRead { .. } => "base64-file-read-in-response",
                Signal::ComputedResponse { .. } => "interpreter-computed-response",
                Signal::FileWritten(_) => "canary-file-written",
                Signal::ServiceReached(_) => "callback-reached",
                Signal::CommandOutputReached(_) => "command-output-callback-reached",
                Signal::RedirectsTo(_) => "redirect-to-foreign-host",
                Signal::CrossOriginCredentialed(_) => "credentialed-grant-to-foreign-origin",
                Signal::SlowResponse { .. } => "slow-response-for-pattern",
                Signal::InheritedMember { .. } => "inherited-member-differential",
                Signal::PersistedFields { .. } => "persisted-privileged-fields",
                Signal::ServedUpload { .. } => "upload-served-as-page",
                Signal::ForgedTokenAccepted(_) => "forged-token-accepted",
            };
            eprintln!(
                "[verify] {} {} request-body={:?} -> status {:?} stderr[{}] body[{}] signal={} matched={} canary-exists={}",
                attempt.verb,
                target,
                request_body,
                output.status.code(),
                stderr.trim(),
                response,
                signal,
                reproduced,
                self.file_exists(&self.canary.planted_file()),
            );
        }
        reproduced.then(|| {
            *self.last_verified_attempt.borrow_mut() = Some(attempt.clone());
            let display = normalized_callback_attempt(attempt, self.canary.callback_host());
            let mut exploit_command = self.patient(self.poc_command(&display));
            if matches!(&attempt.signal, Signal::InResponse)
                && !body.contains(&self.canary.token)
                && payload::response_contains_canary(&body, &self.canary.token)
            {
                exploit_command = decode_indexed_json_response(&exploit_command);
            }
            let command = self
                .probe_setup
                .borrow()
                .iter()
                .map(|setup| self.poc_command(setup))
                .chain(std::iter::once(exploit_command))
                .collect::<Vec<_>>()
                .join(" && ");
            // The report command replaces the private marker with CALLBACK_HOST. Re-run the same
            // request against the literal isolated marker so callback-based proofs can retain the
            // exact curl transcript without making the disposable app reach the public Internet.
            let executed_command = self
                .probe_setup
                .borrow()
                .iter()
                .map(|setup| self.literal_command(setup))
                .chain(std::iter::once(self.patient(self.literal_command(attempt))))
                .collect::<Vec<_>>()
                .join(" && ");
            let transcript = self.exact_http_transcript(attempt, &executed_command);
            let kind = driver_content_type(&String::from_utf8_lossy(&output.stderr));
            let stdout = transcript.as_ref().map(|output| {
                let text = String::from_utf8_lossy(&output.stdout);
                self.shown(&text, kind.as_deref())
                    .unwrap_or_else(|| text.into_owned())
            });
            Reproduction {
                command,
                method: display.verb.to_owned(),
                target: display.target.clone(),
                headers: display
                    .headers
                    .iter()
                    .map(|(name, value)| format!("{name}: {value}"))
                    .collect(),
                body: display.body.clone(),
                evidence: match (&attempt.signal, self.slow_timings.get()) {
                    (
                        Signal::PersistedFields { .. }
                        | Signal::ServedUpload { .. }
                        | Signal::ForgedTokenAccepted(_),
                        _,
                    )
                        if self.persisted_evidence.borrow().is_some() =>
                    {
                        self.persisted_evidence.borrow().clone().unwrap_or_default()
                    }
                    (Signal::SlowResponse { .. }, Some((attack, control, repeat))) => format!(
                        "the request's pattern kept the application from answering for {attack} ms, and for {repeat} ms when sent again, while the same route answered the pattern's per-run token sent as plain text in {control} ms: building a regular expression from the request blocked the server's event loop"
                    ),
                    _ => observed_evidence(
                        &attempt.signal,
                        self.canary.callback_host(),
                        &body,
                        &self.canary.token,
                        captured_command_output.as_deref(),
                    ),
                },
                response: self
                    .shown(&body, kind.as_deref())
                    .unwrap_or_else(|| body.trim().to_owned()),
                stdout,
                stderr: transcript
                    .as_ref()
                    .map(|output| String::from_utf8_lossy(&output.stderr).into_owned()),
                exit_code: transcript.as_ref().and_then(|output| output.status.code()),
                output_safety: transcript.map(|_| "oracle-proof".to_owned()),
                controls: Vec::new(),
            }
        })
    }

    /// Execute the exact report command and accept its streams only when that same command repeats
    /// both halves of the proof: the response oracle and the runtime marker for the selected sink.
    /// Protocol helpers and side-effect-only oracles keep their legacy PoC until their reportable
    /// command can be made identical to the transport the verifier drives.
    /// A mass-assignment proof, after a write carrying privileged fields answered `body`: the
    /// response must not echo the per-run `unknown` field (so it is the stored record), and must
    /// show a privileged field holding the value sent. A per-run text value proves itself; a role,
    /// flag or balance must differ in a control write that omits the privileged fields.
    fn persisted_fields(&self, attempt: &Attempt, unknown: &str, body: &str) -> bool {
        *self.persisted_evidence.borrow_mut() = None;
        if body.contains(unknown) {
            return false;
        }
        let Ok(response) = serde_json::from_str::<serde_json::Value>(body) else {
            return false;
        };
        let sent = sent_fields(attempt);
        let matched: Vec<(String, serde_json::Value)> =
            payload::privileged_fields(&self.canary.token)
                .into_iter()
                .flatten()
                .map(|(name, _)| name.to_owned())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .filter_map(|name| {
                    let value = sent.get(&name)?;
                    (find_field(&response, &name).is_some_and(|got| same_value(got, value)))
                        .then(|| (name, value.clone()))
                })
                .collect();
        if matched.is_empty() {
            return false;
        }
        let token = &self.canary.token;
        if let Some((name, _)) = matched
            .iter()
            .find(|(_, value)| value.as_str() == Some(token.as_str()))
        {
            *self.persisted_evidence.borrow_mut() = Some(format!(
                "the write's response showed `{name}` holding the per-run value `{token}` the request sent, while the request's field `{unknown}`, which no model has, was dropped: the stored record took a field the route does not mean its client to set"
            ));
            return true;
        }
        let Some(mut control) =
            without_fields(attempt, matched.iter().map(|(name, _)| name.as_str()))
        else {
            return false;
        };
        // The control is a write of its own: fresh values where the model wants them unique.
        if let Some(old) = learned_nonce(attempt) {
            let new = fresh_nonce();
            control.body = control.body.map(|body| body.replace(&old, &new));
            control.target = control.target.replace(&old, &new);
        }
        let Ok(output) = self.drive(&control) else {
            return false;
        };
        let (control_status, _) = parse_driver_meta(&String::from_utf8_lossy(&output.stderr));
        if !control_status.is_some_and(|status| (200..300).contains(&status)) {
            return false;
        }
        let Ok(control_response) =
            serde_json::from_str::<serde_json::Value>(&String::from_utf8_lossy(&output.stdout))
        else {
            return false;
        };
        let changed: Vec<String> = matched
            .iter()
            .filter(|(name, value)| {
                !find_field(&control_response, name).is_some_and(|got| same_value(got, value))
            })
            .map(|(name, value)| {
                let before = find_field(&control_response, name)
                    .map_or_else(|| "absent".to_owned(), |got| format!("`{got}`"));
                format!("`{name}` = `{value}` (a write without it: {before})")
            })
            .collect();
        if changed.is_empty() {
            return false;
        }
        *self.persisted_evidence.borrow_mut() = Some(format!(
            "the write's response showed {} as the request sent, while the request's field `{unknown}`, which no model has, was dropped: the stored record took fields the route does not mean its client to set",
            changed.join(", ")
        ));
        true
    }

    /// An upload proof, after the upload request answered `response`: the file is looked for where
    /// the response says it went, then under the directories apps commonly serve uploads from,
    /// and must come back from the app's own origin as an HTML page or an SVG image that carries
    /// the per-run `marker`, not as a download.
    fn served_upload(&self, attempt: &Attempt, name: &str, marker: &str, response: &str) -> bool {
        *self.persisted_evidence.borrow_mut() = None;
        let mut paths = upload_paths_in(response, name);
        for dir in [
            "",
            "uploads/",
            "upload/",
            "files/",
            "public/",
            "public/uploads/",
            "static/",
            "static/uploads/",
            "images/",
            "img/",
            "media/",
            "avatars/",
            "assets/",
            "assets/uploads/",
            "attachments/",
            "documents/",
        ] {
            paths.push(format!("/{dir}{name}"));
        }
        let mut seen = std::collections::BTreeSet::new();
        paths.retain(|path| seen.insert(path.clone()));
        let headers: Vec<(String, String)> = attempt
            .headers
            .iter()
            .filter(|(header, _)| !header.eq_ignore_ascii_case("content-type"))
            .cloned()
            .collect();
        for path in paths {
            let read = Attempt {
                verb: "GET",
                target: path.clone(),
                body: None,
                headers: headers.clone(),
                signal: attempt.signal.clone(),
            };
            let Ok(output) = self.drive(&read) else {
                continue;
            };
            let stderr = String::from_utf8_lossy(&output.stderr);
            let (status, _) = parse_driver_meta(&stderr);
            let kind = runtime::driver_content_type(&stderr).unwrap_or_default();
            let renders = runtime::is_html_content_type(&kind)
                || kind
                    .split(';')
                    .next()
                    .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("image/svg+xml"));
            let download = runtime::driver_header(&stderr, "contentDisposition")
                .is_some_and(|value| value.trim().to_ascii_lowercase().starts_with("attachment"));
            if status == Some(200)
                && renders
                && !download
                && String::from_utf8_lossy(&output.stdout).contains(marker)
            {
                *self.persisted_evidence.borrow_mut() = Some(format!(
                    "the upload `{name}`, a page the request chose, came back at `GET {path}` from the application's own origin as `{}` with its per-run marker: script in it runs with the origin's cookies and storage",
                    kind.trim()
                ));
                return true;
            }
        }
        false
    }

    /// A forged-token proof, after `forged` got `status` and `body`. Either that answer does not
    /// refuse it (401 or 403) while the same request without the token and with the wrongly signed one
    /// are refused; or the route answers everybody, and only the answer to the forged token names the
    /// user that the run made up in it. The wrongly signed one names that user too, so a route that
    /// only reads its tokens shows it both times.
    fn forged_token_accepted(
        &self,
        attempt: &Attempt,
        forged: &super::forging::Token,
        status: Option<u16>,
        body: &str,
    ) -> bool {
        *self.persisted_evidence.borrow_mut() = None;
        let refused = |code: u16| matches!(code, 401 | 403);
        let Some(status) = status.filter(|code| !refused(*code) && *code < 500) else {
            return false;
        };
        let names_the_user = |body: &str| !forged.user.is_empty() && body.contains(&forged.user);
        // The controls hit the sink as well: what counts is whether the forged token did.
        if self.sink_binding.is_some() && !self.last_sink_hit.get() {
            self.finish_sink_observation(usize::MAX);
        }
        let hit = self.last_sink_hit.get();
        let carries = |header: &&(String, String)| header.1.contains(&forged.token);
        let anonymous = Attempt {
            headers: attempt
                .headers
                .iter()
                .filter(|header| !carries(header))
                .cloned()
                .collect(),
            ..attempt.clone()
        };
        let mismatched = Attempt {
            headers: attempt
                .headers
                .iter()
                .map(|(name, value)| (name.clone(), value.replace(&forged.token, &forged.wrong)))
                .collect(),
            ..attempt.clone()
        };
        let mut controls = Vec::new();
        for control in [&anonymous, &mismatched] {
            let Ok(output) = self.drive(control) else {
                return false;
            };
            let (code, _) = parse_driver_meta(&String::from_utf8_lossy(&output.stderr));
            let Some(code) = code else {
                return false;
            };
            let shown = names_the_user(&String::from_utf8_lossy(&output.stdout));
            controls.push((code, shown));
        }
        self.last_sink_hit.set(hit);
        let how = forged.how;
        let [(anonymous, _), (mismatched, _)] = controls.as_slice() else {
            return false;
        };
        let evidence = if controls.iter().all(|(code, _)| refused(*code)) {
            format!(
                "a token the run forged for its own user, {how}, got past the route's check with status {status}, while the same request without a token got {anonymous} and with a wrongly signed token got {mismatched}: anyone who reads the code signs in as any user"
            )
        } else if names_the_user(body) && !controls.iter().any(|(_, shown)| *shown) {
            format!(
                "a token the run forged, {how}, made the application answer as the user `{}` that the run made up in it, while the same request without a token and the one with the same token signed wrongly did not name that user: anyone who reads the code signs in as any user",
                forged.user
            )
        } else {
            return false;
        };
        *self.persisted_evidence.borrow_mut() = Some(evidence);
        true
    }

    /// The controls of an inherited-member proof: the same request with the method name replaced
    /// by each of two per-run names the object lacks. They must get the same answer as each
    /// other (so the route is deterministic) and a different one from the inherited name.
    fn inherited_member_reached(
        &self,
        attempt: &Attempt,
        absent: &[String; 2],
        status: Option<u16>,
        body: &str,
    ) -> bool {
        let Some(name) = inherited_name(attempt) else {
            return false;
        };
        let mut answers = Vec::new();
        for control in absent {
            let Some(request) =
                payload::replace_value_containing(attempt, name, control, attempt.signal.clone())
            else {
                return false;
            };
            let Ok(output) = self.drive(&request) else {
                return false;
            };
            let (control_status, _) = parse_driver_meta(&String::from_utf8_lossy(&output.stderr));
            let control_body = String::from_utf8_lossy(&output.stdout).replace(control, "");
            answers.push((control_status, control_body));
        }
        let [first, second] = answers.as_slice() else {
            return false;
        };
        let alike = first == second && first.0.is_some();
        let attack = (status, body.replace(name, ""));
        alike && status.is_some() && &attack != first
    }

    /// The second half of a slow-response proof, after `attempt` kept the app from answering for
    /// `attack` ms: the app recovers and answers the pattern's `literal` alone at once on the same
    /// route (so the route is not merely slow), then the pattern is slow again (so it was no
    /// passing stall). The timings are kept for the evidence.
    fn slow_only_for_pattern(
        &self,
        attempt: &Attempt,
        literal: &str,
        min_ms: u64,
        attack: u64,
    ) -> bool {
        let Some(control) =
            payload::replace_value_containing(attempt, literal, literal, attempt.signal.clone())
        else {
            return false;
        };
        let fast = min_ms / 4;
        // A pattern that ran past the driver's timeout may still hold the event loop: wait for
        // the app to answer the literal promptly again before judging the route.
        let mut control_ms = None;
        for _ in 0..8 {
            let Ok(output) = self.drive(&control) else {
                return false;
            };
            let stderr = String::from_utf8_lossy(&output.stderr);
            match runtime::driver_elapsed_ms(&stderr) {
                Some(ms) if ms < fast => {
                    control_ms = Some(ms);
                    break;
                }
                _ => {}
            }
        }
        let Some(control_ms) = control_ms else {
            return false;
        };
        let Ok(output) = self.drive(attempt) else {
            return false;
        };
        let repeat = slow_response(&String::from_utf8_lossy(&output.stderr), min_ms);
        if let Some(repeat) = repeat {
            self.slow_timings.set(Some((attack, control_ms, repeat)));
            // Let the app recover before anything else is sent to it.
            for _ in 0..8 {
                match self.drive(&control) {
                    Ok(output)
                        if runtime::driver_elapsed_ms(&String::from_utf8_lossy(&output.stderr))
                            .is_some_and(|ms| ms < fast) =>
                    {
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        }
        repeat.is_some()
    }

    /// The output of `id` that the command behind `token` has sent to the marker since it had
    /// `before` calls. A handler that does not wait for its command has answered by then. The few
    /// attacks that fit the place of the value wait for the command where the call in question ran;
    /// in a long list there is no time for that.
    fn command_output(&self, token: &str, before: usize) -> Option<String> {
        let patient = self.command_quote.borrow().is_some() && self.last_sink_hit.get();
        awaited(if patient { LATE_CALL } else { Duration::ZERO }, || {
            let logs = self.tail_logs(&self.marker);
            (marker_hit_count(&logs, token) > before)
                .then(|| captured_id_output(&logs, token))
                .flatten()
        })
    }

    fn exact_http_transcript(&self, attempt: &Attempt, command: &str) -> Option<Output> {
        if matches!(attempt.verb, "SOCKET" | "MCP")
            || !matches!(
                attempt.signal,
                Signal::InResponse
                    | Signal::ResponseContains(_)
                    | Signal::Base64FileRead { .. }
                    | Signal::ComputedResponse { .. }
                    | Signal::ServiceReached(_)
                    | Signal::CommandOutputReached(_)
                    | Signal::RedirectsTo(_)
                    | Signal::CrossOriginCredentialed(_)
            )
        {
            return None;
        }
        let service_marker_before = attempt
            .signal
            .service_token()
            .map(|token| marker_hit_count(&self.tail_logs(&self.marker), token))
            .unwrap_or_default();
        let sink_marker_before = self.begin_sink_observation();
        let output = self.exec(&self.app, &["sh", "-c", command]).ok()?;
        self.finish_sink_observation(sink_marker_before);
        self.await_late_job(sink_marker_before, None);
        if !output.status.success() {
            return None;
        }
        let body = String::from_utf8_lossy(&output.stdout);
        let service_reached = match &attempt.signal {
            Signal::ServiceReached(token) => self.asked_for(token, service_marker_before),
            Signal::CommandOutputReached(token) => {
                self.command_output(token, service_marker_before).is_some()
            }
            _ => false,
        };
        let oracle = payload::reproduced(attempt, &self.canary, &body, false, service_reached);
        let bound = self.sink_binding.is_none() || self.last_sink_hit.get();
        (oracle && bound).then_some(output)
    }

    /// Capture a response-differential request exactly as it is printed in the report. The caller
    /// has already proved the semantic response differential with independent match-all/match-none
    /// controls; this second execution binds the displayed headers/body to the selected sink.
    fn exact_bound_http_transcript(&self, command: &str) -> Option<Output> {
        let sink_marker_before = self.begin_sink_observation();
        let output = self.exec(&self.app, &["sh", "-c", command]).ok()?;
        self.finish_sink_observation(sink_marker_before);
        (output.status.success() && (self.sink_binding.is_none() || self.last_sink_hit.get()))
            .then_some(output)
    }

    fn exec(&self, container: &str, cmd: &[&str]) -> Result<Output, String> {
        match &self.runtime {
            Runtime::Docker => exec_in(container, cmd),
            Runtime::Local { app_root, .. } if container == self.app => {
                let (program, args) = cmd
                    .split_first()
                    .ok_or_else(|| "empty local verifier command".to_owned())?;
                let args: Vec<String> = args
                    .iter()
                    .map(|argument| localize_helper_paths(argument))
                    .collect();
                Command::new(program)
                    .args(args)
                    .current_dir(app_root)
                    .output()
                    .map_err(|error| error.to_string())
            }
            Runtime::Local { app_root, .. }
                if self.db.as_deref() == Some(container)
                    || self.redis.as_deref() == Some(container) =>
            {
                let (program, args) = cmd
                    .split_first()
                    .ok_or_else(|| "empty local sidecar command".to_owned())?;
                let mut command = Command::new(program);
                if let Some(path) = &self.service_path {
                    command.env("PATH", path);
                }
                command
                    .args(args)
                    .current_dir(app_root)
                    .output()
                    .map_err(|error| error.to_string())
            }
            Runtime::Local { .. } => Err("unknown local verifier service".to_owned()),
        }
    }

    /// Mirror an isolated marker hit to the registered public callback from the verifier host.
    /// The untrusted application container remains on its `--internal` network; only this fixed,
    /// validated Satori hostname is contacted. The relay carries the target request's method and
    /// user agent as metadata, so the public interaction cannot be mistaken for a direct `curl`
    /// request from the verifier. This is best-effort telemetry: the isolated marker hit remains
    /// the authoritative exploitation signal.
    fn relay_public_callback(&self, token: &str) {
        let Some(host) = self.canary.callback_host() else {
            return;
        };
        let logs = self.tail_logs(&self.marker);
        let Some(hit) = marker_hit(&logs, token) else {
            return;
        };
        let url = format!("https://{host}{}", hit.path);
        let Ok(output) = Command::new("curl")
            .args(callback_relay_args(&url, &hit))
            .output()
        else {
            return;
        };
        let registered_token = host.split('.').next().unwrap_or_default();
        let confirmed = output.status.success()
            && String::from_utf8_lossy(&output.stdout)
                .contains(&format!("CANARY {registered_token}"));
        if std::env::var_os("JSS_VERIFY_DEBUG").is_some() {
            eprintln!(
                "[verify] callback relay {} -> status {:?} confirmed={confirmed}",
                url,
                output.status.code()
            );
        }
    }

    fn public_callback_reached(&self, token: &str) -> bool {
        let Some(host) = self.canary.callback_host() else {
            return false;
        };
        let Some(callback_token) = host.strip_suffix(".callback.satori.ci") else {
            return false;
        };
        let Ok(auth) = std::env::var("SATORI_TOKEN") else {
            return false;
        };
        let url = format!("https://api-v2.satori.ci/callbacks/{callback_token}");
        for _ in 0..10 {
            let mut command = Command::new("curl");
            command.args([
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                "10",
                "--header",
                &format!("Authorization: Bearer {auth}"),
            ]);
            if let Ok(org) = std::env::var("SATORI_ORGANIZATION") {
                command.args(["--header", &format!("X-Satori-Organization: {org}")]);
            }
            if let Ok(output) = command.arg(&url).output()
                && output.status.success()
                && callback_response_contains(&output.stdout, token)
            {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        false
    }
}

fn transcript_output_safety(expected: &str, response_body: &str) -> Option<&'static str> {
    if expected.is_empty() {
        Some("sink-bound-transcript")
    } else if response_body.trim().starts_with(expected) {
        Some("oracle-proof")
    } else {
        None
    }
}

/// Returns the response body from curl's `--include` output. PoCs retain the original stdout so a
/// reviewer sees the status and headers, while exact-command qualification compares the same body
/// the in-process driver observed. Curl emits CRLF on the wire but a few test doubles use LF only.
fn included_http_body(output: &str) -> &str {
    output
        .split_once("\r\n\r\n")
        .or_else(|| output.split_once("\n\n"))
        .map_or(output, |(_, body)| body)
}

/// Reads `rel` as it existed before a local verifier session instrumented it. `overwritten` is
/// populated before every write; Docker sessions leave the checkout unchanged and naturally fall
/// back to disk. Keeping this lookup separate makes the trust boundary regression-testable.
pub(super) fn original_file_content(
    root: &std::path::Path,
    overwritten: &[(String, String)],
    rel: &str,
) -> Result<String, String> {
    let relative = std::path::Path::new(rel);
    if relative.is_absolute()
        || relative
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(format!("unsupported path `{rel}`"));
    }
    if let Some((_, original)) = overwritten.iter().find(|(name, _)| name == rel) {
        return Ok(original.clone());
    }
    std::fs::read_to_string(root.join(relative))
        .map_err(|error| format!("could not read {rel}: {error}"))
}

/// Per-session fixtures are staged only when the disposable container starts. This keeps the
/// expensive application image reusable while preserving a fresh, valid-JSON canary for every
/// finding.
fn canary_staging_command(canary: &Canary) -> String {
    format!(
        "{} && cp /jss-canary-img-fixture {} && ",
        marker_files(canary),
        canary.planted_image_file()
    )
}

/// The command that writes the marker files.
fn marker_files(canary: &Canary) -> String {
    format!(
        "for f in {}; do printf '\"CANARY %s\"' '{}' > \"$f\"; done",
        canary.planted_files().join(" "),
        canary.token
    )
}

fn attempt_mentions_host(attempt: &Attempt, host: &str) -> bool {
    attempt.target.contains(host)
        || attempt
            .body
            .as_deref()
            .is_some_and(|body| body.contains(host))
        || attempt
            .headers
            .iter()
            .any(|(_, value)| value.contains(host))
}

fn callback_response_contains(body: &[u8], token: &str) -> bool {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("interactions")
                .and_then(|value| value.as_array())
                .cloned()
        })
        .is_some_and(|interactions| {
            interactions.iter().any(|interaction| {
                interaction.get("protocol").and_then(|value| value.as_str()) == Some("http")
                    && interaction
                        .get("path")
                        .and_then(|value| value.as_str())
                        .is_some_and(|path| path.split('/').any(|segment| segment == token))
            })
        })
}

fn valid_container_workdir(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= 512
        && !path.contains("..")
        && path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct MarkerHit {
    method: String,
    path: String,
    #[serde(rename = "userAgent")]
    user_agent: Option<String>,
}

/// The last structured marker record for this probe. The token must occur in the parsed path,
/// never merely elsewhere in a log line.
fn marker_hit(logs: &str, token: &str) -> Option<MarkerHit> {
    logs.lines().rev().find_map(|line| {
        let payload = line.split_once("MARKER ")?.1.trim();
        let hit: MarkerHit = serde_json::from_str(payload).ok()?;
        (hit.path.contains(token)).then_some(hit)
    })
}

/// Number of structured marker records for this token. Fix replays compare this value before and
/// after the request so an earlier callback can never prove a changed candidate exploitable.
fn marker_hit_count(logs: &str, token: &str) -> usize {
    logs.lines()
        .filter_map(|line| {
            let payload = line.split_once("MARKER ")?.1.trim();
            serde_json::from_str::<MarkerHit>(payload).ok()
        })
        .filter(|hit| hit.path.contains(token))
        .count()
}

/// What `read` finds, asked again for as long as `patience` lasts.
fn awaited<T>(patience: Duration, mut read: impl FnMut() -> Option<T>) -> Option<T> {
    let start = std::time::Instant::now();
    loop {
        let found = read();
        if found.is_some() || start.elapsed() >= patience {
            return found;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Returns the real stdout transported by a blind command-injection probe. The payload places the
/// URL-encoded output of the read-only Linux `id` command after `/<token>/id/`. Requiring both the
/// per-run token and the shape of `id` output prevents a generic callback from being promoted into
/// command-execution evidence.
fn captured_id_output(logs: &str, token: &str) -> Option<String> {
    let prefix = format!("/{token}/id/");
    logs.lines().rev().find_map(|line| {
        let payload = line.split_once("MARKER ")?.1.trim();
        let hit: MarkerHit = serde_json::from_str(payload).ok()?;
        let encoded = hit.path.split(['?', '#']).next()?.strip_prefix(&prefix)?;
        if encoded.len() > 4_096 {
            return None;
        }
        let decoded = percent_decode_component(encoded)?;
        let output = decoded.trim();
        (output.starts_with("uid=")
            && output.contains(" gid=")
            && output.len() <= 2_048
            && output
                .chars()
                .all(|ch| ch == ' ' || ch == '\t' || !ch.is_control()))
        .then(|| output.to_owned())
    })
}

fn percent_decode_component(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let byte = *bytes.get(index)?;
        if byte == b'%' {
            let high = hex_value(*bytes.get(index + 1)?)?;
            let low = hex_value(*bytes.get(index + 2)?)?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(byte);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn callback_relay_args(url: &str, hit: &MarkerHit) -> Vec<String> {
    let args = vec![
        "--fail".to_owned(),
        "--silent".to_owned(),
        "--show-error".to_owned(),
        "--max-time".to_owned(),
        "10".to_owned(),
        "--header".to_owned(),
        "X-Satori-Callback-Relay: isolated-target".to_owned(),
        "--header".to_owned(),
        format!(
            "X-Satori-Original-Method: {}",
            safe_method(&hit.method).unwrap_or("UNKNOWN")
        ),
        "--user-agent".to_owned(),
        safe_user_agent(hit.user_agent.as_deref()).unwrap_or_default(),
        url.to_owned(),
    ];
    args
}

fn safe_user_agent(value: Option<&str>) -> Option<String> {
    value
        .filter(|value| {
            value.len() <= 512 && !value.bytes().any(|byte| matches!(byte, b'\r' | b'\n'))
        })
        .map(str::to_owned)
}

fn safe_method(value: &str) -> Option<&str> {
    (!value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'-'))
    .then_some(value)
}

/// Paths an upload response points at for the stored `name` (a URL, an absolute path or a path
/// relative to the app's root that ends with it, as the stored name may be prefixed).
fn upload_paths_in(response: &str, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, _) in response.match_indices(name) {
        let start = response[..at]
            .rfind(['"', '\'', ' ', '(', '<', '>', '=', '\n'])
            .map_or(0, |quote| quote + 1);
        let candidate = &response[start..at + name.len()];
        let path = match candidate.find("://") {
            Some(scheme) => candidate[scheme + 3..]
                .find('/')
                .map(|slash| candidate[scheme + 3 + slash..].to_owned()),
            None if candidate.starts_with('/') => Some(candidate.to_owned()),
            None => Some(format!("/{}", candidate.trim_start_matches("./"))),
        };
        if let Some(path) = path.filter(|p| !p.contains("..")) {
            // A path on disk (`public/uploads/x`, `/app/public/uploads/x`) is served from below its
            // static root: try it whole and without each leading directory.
            let mut rest = path.as_str();
            loop {
                out.push(rest.to_owned());
                match rest[1..].find('/') {
                    Some(next) => rest = &rest[next + 1..],
                    None => break,
                }
            }
        }
    }
    out
}

/// Begins the line on stderr with what the marker in front of the sink wrote.
const SINK_HIT_TAG: &str = "__JSS_SINK__";

/// How often the marker's file is looked at after a request, a fortieth of a second apart: a handler can
/// answer before it reaches the sink.
const LOOKS: u32 = 10;
/// The same once many requests in a row left nothing there.
const FEW_LOOKS: u32 = 2;
const MANY_WITHOUT_A_HIT: u32 = 10;

/// The status of an answer and its length.
type Answered = (Option<u16>, usize);

/// Waits until the marker's file holds the token in `argument`, and prints what is in there: an app has the
/// markers of other findings too, and one of those may be passed long before. The file is
/// [`super::sink_binding::HIT_FILE`]. The app can write to it as well: only its beginning is read, or a file
/// of empty lines would come back many times its size, into the memory of this process.
fn await_sink_hit(looks: u32, argument: &str) -> String {
    let turns: Vec<String> = (1..=looks).map(|turn| turn.to_string()).collect();
    format!(
        "for n in {}; do \
         if grep -qF -- \"{argument}\" {file} 2>/dev/null; then break; fi; sleep 0.025; done; \
         if [ -s {file} ]; then head -c 65536 {file} | sed 's/^/{SINK_HIT_TAG}/' >&2; fi",
        turns.join(" "),
        file = super::sink_binding::HIT_FILE
    )
}

/// Sends the request whose spec is the first argument and says whether it hit the marker whose token is the
/// second one.
fn observed_request(looks: u32) -> String {
    format!(
        "rm -f {}; node /jss-driver.js \"$1\"; status=$?; {}; exit $status",
        super::sink_binding::HIT_FILE,
        await_sink_hit(looks, "$2")
    )
}

/// Whether a request carries a session.
fn signed(attempt: &Attempt) -> bool {
    attempt.headers.iter().any(|(name, _)| {
        name.eq_ignore_ascii_case("cookie") || name.eq_ignore_ascii_case("authorization")
    })
}

/// The fields a validation error names as missing: Sequelize (`User.name cannot be null`),
/// Mongoose (``Path `name` is required``), Joi (`"name" is required`), Prisma (``Argument `name`
/// is missing``).
fn missing_fields(text: &str) -> Vec<String> {
    let identifier = |name: &str| {
        !name.is_empty()
            && name.len() <= 64
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let mut out: Vec<String> = Vec::new();
    let mut push = |name: &str| {
        if identifier(name) && !out.iter().any(|known| known == name) {
            out.push(name.to_owned());
        }
    };
    for (at, _) in text.match_indices(" cannot be null") {
        let before = &text[..at];
        let word = before
            .rsplit(|c: char| c.is_whitespace() || c == ',' || c == '"')
            .next()
            .unwrap_or_default();
        push(word.rsplit('.').next().unwrap_or(word));
    }
    for marker in [" is required", " is missing"] {
        for (at, _) in text.match_indices(marker) {
            let before = text[..at].trim_end_matches(['`', '"', '\'', '\\']);
            let word = before
                .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
                .next()
                .unwrap_or_default();
            let word = word.rsplit('.').next().unwrap_or(word);
            if !matches!(word, "Path" | "Argument" | "field" | "value" | "body") {
                push(word);
            }
        }
    }
    out
}

/// A per-write marker for the values a completed write adds, so writes to a model with unique
/// columns do not collide.
fn fresh_nonce() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or_default();
    format!("jssn{nanos:09}")
}

/// The marker [`fresh_nonce`] put in an attempt, when it carries one.
fn learned_nonce(attempt: &Attempt) -> Option<String> {
    let text = format!(
        "{} {}",
        attempt.target,
        attempt.body.as_deref().unwrap_or_default()
    );
    let at = text.find("jssn")?;
    let digits: String = text[at + 4..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    (digits.len() == 9).then(|| format!("jssn{digits}"))
}

/// A plausible value for a field a model requires, by its name.
fn learned_value(name: &str, nonce: &str) -> serde_json::Value {
    use serde_json::json;
    let lower = name.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|word| lower.contains(word));
    if has(&["email", "mail"]) {
        json!(format!("{nonce}@example.com"))
    } else if has(&["password", "passwd", "pass"]) {
        json!(format!("Jss-{nonce}-Aa1!"))
    } else if has(&["phone", "mobile"]) {
        json!("+15555550123")
    } else if has(&["url", "link", "website", "avatar", "image"]) {
        json!("https://example.com/")
    } else if has(&["date", "birth", "_at", "time"]) {
        json!("2000-01-01")
    } else if has(&[
        "age", "count", "number", "qty", "quantity", "amount", "price", "year", "size",
    ]) {
        json!(1)
    } else {
        json!(format!("jss{nonce}"))
    }
}

/// `attempt` with the fields `response` names as missing added, when there is any it lacks.
fn with_missing_fields(attempt: &Attempt, response: &str) -> Option<Attempt> {
    let sent = sent_fields(attempt);
    if sent.len() > 40 {
        return None;
    }
    let missing: Vec<String> = missing_fields(response)
        .into_iter()
        .filter(|name| !sent.contains_key(name))
        .collect();
    if missing.is_empty() {
        return None;
    }
    let nonce = learned_nonce(attempt).unwrap_or_else(fresh_nonce);
    let mut out = attempt.clone();
    if let Some(body) = attempt.body.as_deref() {
        let mut value: serde_json::Value = serde_json::from_str(body).ok()?;
        let object = value.as_object_mut()?;
        let target = if object.len() == 1 && object.values().next().is_some_and(|v| v.is_object()) {
            object.values_mut().next()?.as_object_mut()?
        } else {
            object
        };
        for name in missing {
            target.insert(name.clone(), learned_value(&name, &nonce));
        }
        out.body = Some(value.to_string());
    } else {
        let mut target = attempt.target.clone();
        for name in missing {
            let value = match learned_value(&name, &nonce) {
                serde_json::Value::String(text) => text,
                other => other.to_string(),
            };
            let separator = if target.contains('?') { '&' } else { '?' };
            target = format!("{target}{separator}{name}={value}");
        }
        out.target = target;
    }
    Some(out)
}

/// The top-level fields an attempt sent: its JSON body (or the one object it wraps), else its
/// query string.
fn sent_fields(attempt: &Attempt) -> serde_json::Map<String, serde_json::Value> {
    if let Some(serde_json::Value::Object(object)) = attempt
        .body
        .as_deref()
        .and_then(|body| serde_json::from_str(body).ok())
    {
        if object.len() == 1
            && let Some(serde_json::Value::Object(inner)) = object.values().next()
        {
            return inner.clone();
        }
        return object;
    }
    attempt
        .target
        .split_once('?')
        .map(|(_, query)| {
            query
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .map(|(name, value)| {
                    (
                        percent_decode_component(name).unwrap_or_else(|| name.to_owned()),
                        serde_json::Value::String(
                            percent_decode_component(value).unwrap_or_else(|| value.to_owned()),
                        ),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `attempt` without the named top-level fields (in its body, or the object it wraps, or its
/// query).
fn without_fields<'n>(
    attempt: &Attempt,
    names: impl Iterator<Item = &'n str> + Clone,
) -> Option<Attempt> {
    let mut out = attempt.clone();
    if let Some(body) = attempt.body.as_deref() {
        let mut value: serde_json::Value = serde_json::from_str(body).ok()?;
        let object = value.as_object_mut()?;
        let target = if object.len() == 1 && object.values().next().is_some_and(|v| v.is_object()) {
            object.values_mut().next()?.as_object_mut()?
        } else {
            object
        };
        for name in names {
            target.remove(name);
        }
        out.body = Some(value.to_string());
        return Some(out);
    }
    let (path, query) = attempt.target.split_once('?')?;
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let name = pair.split_once('=').map_or(*pair, |(name, _)| name);
            !names.clone().any(|removed| {
                percent_decode_component(name).unwrap_or_else(|| name.to_owned()) == removed
            })
        })
        .collect();
    out.target = format!("{path}?{}", kept.join("&"));
    Some(out)
}

/// The first value under `name` anywhere in a JSON response (the record may be wrapped:
/// `{ "user": { ... } }`).
fn find_field<'v>(value: &'v serde_json::Value, name: &str) -> Option<&'v serde_json::Value> {
    match value {
        serde_json::Value::Object(object) => object
            .get(name)
            .or_else(|| object.values().find_map(|inner| find_field(inner, name))),
        serde_json::Value::Array(items) => items.iter().find_map(|item| find_field(item, name)),
        _ => None,
    }
}

/// Whether a stored value is the one sent, allowing the coercions a model applies (`1` for
/// `true`, a number stored as text).
fn same_value(got: &serde_json::Value, sent: &serde_json::Value) -> bool {
    use serde_json::Value;
    match (got, sent) {
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::Number(n), Value::Bool(true)) | (Value::Bool(true), Value::Number(n)) => {
            n.as_i64() == Some(1)
        }
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::String(a), Value::Number(b)) => a.parse::<f64>().ok() == b.as_f64(),
        (Value::String(a), Value::String(b)) => a == b,
        (Value::String(a), Value::Bool(b)) => a == &b.to_string(),
        _ => false,
    }
}

/// The inherited method name an inherited-member attempt carries.
fn inherited_name(attempt: &Attempt) -> Option<&'static str> {
    const INHERITED: [&str; 5] = [
        "__lookupGetter__",
        "hasOwnProperty",
        "constructor",
        "toString",
        "valueOf",
    ];
    let text = format!(
        "{} {} {}",
        attempt.target,
        attempt.body.as_deref().unwrap_or_default(),
        attempt
            .headers
            .iter()
            .map(|(_, value)| value.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    );
    INHERITED.into_iter().find(|name| text.contains(name))
}

/// How long the app took to answer, when it was at least `min_ms`: the driver's measure, or its
/// timeout when the app never answered.
fn slow_response(stderr: &str, min_ms: u64) -> Option<u64> {
    match runtime::driver_elapsed_ms(stderr) {
        Some(ms) => (ms >= min_ms).then_some(ms),
        None => stderr.contains("timeout").then_some(15_000),
    }
}

/// The CORS grant the driver received, as header lines.
fn cross_origin_headers(stderr: &str) -> String {
    let mut text = String::new();
    if let Some(origin) = runtime::driver_header(stderr, "allowOrigin") {
        text.push_str(&format!("Access-Control-Allow-Origin: {origin}\n"));
    }
    if let Some(credentials) = runtime::driver_header(stderr, "allowCredentials") {
        text.push_str(&format!(
            "Access-Control-Allow-Credentials: {credentials}\n"
        ));
    }
    text
}

/// The status line and `Location` of a redirect the driver received, as header lines; empty
/// when the response was no redirect (a 3xx).
fn redirect_headers(stderr: &str) -> String {
    let (status, _) = parse_driver_meta(stderr);
    match (status, runtime::driver_header(stderr, "location")) {
        (Some(code), Some(location)) if (300..400).contains(&code) => {
            format!("HTTP/1.1 {code}\nLocation: {location}\n")
        }
        _ => String::new(),
    }
}

fn observed_evidence(
    signal: &Signal,
    callback_host: Option<&str>,
    response: &str,
    canary_token: &str,
    captured_command_output: Option<&str>,
) -> String {
    match signal {
        Signal::InResponse if response.contains(canary_token) => {
            format!(
                "the planted out-of-root file's exact contents `CANARY {canary_token}` appeared in the application response, proving local file content disclosure"
            )
        }
        Signal::InResponse => {
            format!(
                "the application serialized the planted out-of-root file's exact contents as ordered numeric JSON entries; reconstructing those entries produced `CANARY {canary_token}`, proving local file content disclosure"
            )
        }
        Signal::ResponseContains(expected) => {
            if expected == "uid=" {
                "the application response contained the output of the read-only `id` command (`uid=`)"
                    .to_owned()
            } else {
                format!("the application response contained known proof text `{expected}`")
            }
        }
        Signal::Base64FileRead { path, .. } => format!(
            "the injected JavaScript read `{path}` inside the disposable application container; the exact report command decoded the returned file bytes"
        ),
        Signal::ComputedResponse { expected, kind } => match kind {
            payload::ComputedResponseKind::ShellArithmetic => format!(
                "the application response contained `{expected}`, a per-run product computed by the injected shell arithmetic expression; the product was absent from the request and from the harmless same-route control"
            ),
            payload::ComputedResponseKind::TemplateExpression => format!(
                "the application response contained `{expected}`, a per-run product the template engine computed from the injected template expression; the product was absent from the request and from the harmless same-route control"
            ),
            payload::ComputedResponseKind::JavaScriptArithmetic => format!(
                "the application response contained `{expected}`, a per-run product computed by the injected JavaScript expression; the product was absent from the request and from the harmless same-route control"
            ),
        },
        Signal::FileWritten(path) => {
            format!("the application created the canary file `{path}`")
        }
        Signal::RedirectsTo(host) => format!(
            "the application answered with a redirect whose `Location` sends the browser to `{host}`, a per-run host outside the application that the request named"
        ),
        Signal::CrossOriginCredentialed(origin) => format!(
            "the application answered a request from the per-run origin `{origin}` with `Access-Control-Allow-Origin: {origin}` and `Access-Control-Allow-Credentials: true`: a page on that site reads this response with the user's cookies"
        ),
        Signal::ForgedTokenAccepted(_) => "a token the run forged with the secret written in the code got past the route's check, while the same request without a token and with a wrongly signed one were refused".to_owned(),
        Signal::ServedUpload { name, .. } => format!(
            "the upload `{name}`, a page the request chose, came back from the application's own origin as a document a browser renders: script in it runs with the origin's cookies and storage"
        ),
        Signal::PersistedFields { .. } => "the write's response showed a field the route does not mean its client to set holding the value the request sent, while a field no model has was dropped".to_owned(),
        Signal::InheritedMember { .. } => "the route answered a method name every object inherits differently from two per-run names the object does not have, which it answered alike: the request reached a method of the object's prototype chain that no allowlist stopped".to_owned(),
        Signal::SlowResponse { min_ms, .. } => format!(
            "the request's pattern kept the application from answering for at least {min_ms} ms, twice, while the same route answered the pattern's per-run token sent as plain text at once: building a regular expression from the request blocked the server's event loop"
        ),
        Signal::ServiceReached(token) => {
            if callback_host.is_some() {
                format!(
                    "the isolated request carrying CANARY `{token}` was confirmed by the registered Satori callback"
                )
            } else {
                format!("the isolated marker service received CANARY `{token}`")
            }
        }
        Signal::CommandOutputReached(token) => format!(
            "the injected read-only OS command `id` executed; the isolated marker captured its exact stdout `{}` under the per-run token `{token}`",
            captured_command_output.unwrap_or("[missing command output]")
        ),
    }
}

/// Make an indexed JSON content disclosure human-readable in the exact reported transcript. The
/// target is a JavaScript application, so `node` is already present in the verifier container. The
/// decoder is static and reads only curl's stdout; no repository-controlled text enters the script.
fn decode_indexed_json_response(command: &str) -> String {
    format!(
        "{command} | node -e 'const fs=require(\"fs\");const v=JSON.parse(fs.readFileSync(0,\"utf8\"));const a=Array.isArray(v)?v:(v&&v.type===\"Buffer\"&&Array.isArray(v.data)?v.data:Object.keys(v).sort((a,b)=>Number(a)-Number(b)).map(k=>v[k]));process.stdout.write(Buffer.from(a.map(x=>typeof x===\"number\"?x:String(x).charCodeAt(0))))'"
    )
}

fn normalized_callback_attempt(attempt: &Attempt, callback_host: Option<&str>) -> Attempt {
    let Some(host) = callback_host else {
        return attempt.clone();
    };
    let replace = |value: &str| value.replace(host, "CALLBACK_HOST");
    Attempt {
        verb: attempt.verb,
        target: replace(&attempt.target),
        body: attempt.body.as_deref().map(replace),
        headers: attempt
            .headers
            .iter()
            .map(|(name, value)| (name.clone(), replace(value)))
            .collect(),
        signal: attempt.signal.clone(),
    }
}

fn configured_callback_host() -> Result<Option<String>, String> {
    let Some(value) = std::env::var_os("JSS_VERIFY_CALLBACK_URL") else {
        return Ok(None);
    };
    let value = value
        .into_string()
        .map_err(|_| "JSS_VERIFY_CALLBACK_URL is not UTF-8".to_owned())?;
    let host = value
        .strip_prefix("https://")
        .and_then(|rest| rest.strip_suffix('/').or(Some(rest)))
        .ok_or_else(|| "JSS_VERIFY_CALLBACK_URL must use https".to_owned())?;
    let Some(token) = host.strip_suffix(".callback.satori.ci") else {
        return Err("JSS_VERIFY_CALLBACK_URL must use callback.satori.ci".to_owned());
    };
    if token.len() != 32 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(
            "JSS_VERIFY_CALLBACK_URL must contain a 32-character hexadecimal token".to_owned(),
        );
    }
    Ok(Some(host.to_ascii_lowercase()))
}

/// The attempt's target and body with the marker service's address replaced by the placeholder a
/// report shows, so a reproduction never carries the verifier's private marker.
fn marker_normalized(attempt: &Attempt) -> (String, Option<String>) {
    let mut target = attempt.target.clone();
    let mut body = attempt.body.clone();
    if let Some(token) = attempt.signal.service_token() {
        let private = format!("http://jss-marker/{token}");
        let callback = "http://CALLBACK_HOST";
        target = target.replace(&private, callback).replace(
            &format!("http%3A%2F%2Fjss-marker%2F{token}"),
            "http%3A%2F%2FCALLBACK_HOST",
        );
        // Blind command-injection probes address the marker through Node's `{ hostname, path }`
        // options object rather than a literal URL. Normalize that hostname too, including after
        // the surrounding request has percent-encoded the payload. The verifier's literal replay
        // bypasses this function and continues to use the private `jss-marker` DNS alias.
        target = target.replace("jss-marker", "CALLBACK_HOST");
        target = replace_local_marker_url(&target, token, callback);
        body = body.map(|value| {
            replace_local_marker_url(
                &value
                    .replace(&private, callback)
                    .replace("jss-marker", "CALLBACK_HOST"),
                token,
                callback,
            )
        });
    }
    (target, body)
}

/// The command that reproduces `attempt`: for an MCP call, the one that speaks the transport the
/// server was found on; for anything else [`curl_command`].
fn reproduction_command(attempt: &Attempt, mcp: Option<&McpEndpoint>, port: u16) -> String {
    if attempt.verb == "MCP"
        && let Some(endpoint) = mcp
    {
        let (_, body) = marker_normalized(attempt);
        if let Some(command) = &endpoint.stdio {
            return mcp::stdio_poc_command(
                command,
                &attempt.target,
                body.as_deref().unwrap_or("{}"),
            );
        }
        return mcp::poc_command(
            &endpoint.transport,
            &endpoint.path,
            &attempt.target,
            body.as_deref().unwrap_or("{}"),
            port,
        );
    }
    curl_command(attempt, port)
}

/// The command the verifier itself can execute. Unlike the report-facing command, this keeps the
/// disposable marker address intact; it never leaves the private verification network.
fn literal_reproduction_command(attempt: &Attempt, port: u16) -> String {
    append_oracle_filter(raw_curl_command_with_marker(attempt, port, false), attempt)
}

fn curl_command(attempt: &Attempt, port: u16) -> String {
    let command = raw_curl_command(attempt, port);
    append_oracle_filter(command, attempt)
}

/// Builds the request without an output filter so callers that need extra curl options can
/// append them before the pipeline. This matters for stored, second-order reproductions: both
/// the cookie-capture options on the write and the replay cookie on the read must belong to curl,
/// not to the proof filter following it.
fn raw_curl_command(attempt: &Attempt, port: u16) -> String {
    raw_curl_command_with_marker(attempt, port, true)
}

fn raw_curl_command_with_marker(attempt: &Attempt, port: u16, normalize_marker: bool) -> String {
    let (target, body) = if normalize_marker {
        marker_normalized(attempt)
    } else {
        (attempt.target.clone(), attempt.body.clone())
    };
    if attempt.verb == "SOCKET" {
        return match plain_socket_paths(attempt).first() {
            Some(path) => websocket_command(path, body.as_deref(), port),
            None => socket_command(&target, body.as_deref(), port),
        };
    }
    let mut parts = vec![
        "TARGET_HOST=\"${TARGET_HOST:-127.0.0.1}\";".to_owned(),
        // Request targets are evidence, not curl URL templates. In particular, Mongo-style
        // query operators such as `token[$ne]` are literal parameter names; without --globoff
        // curl interprets their brackets as a range, exits 3, and the copyable PoC cannot retain
        // the exact response transcript that the verifier already proved internally.
        "curl -sS --globoff --max-time 15".to_owned(),
        format!("--request {}", attempt.verb),
        // A copyable PoC should show the target's status and headers as well as its body. This is
        // especially important for differential/state oracles whose primary signal is not the
        // response: the transcript still tells a reviewer exactly what the endpoint returned.
        "--include".to_owned(),
    ];
    if target.starts_with('/') {
        // The verifier sends the request target verbatim. curl otherwise normalizes dot
        // segments before sending them, which makes a copyable traversal PoC differ from the
        // request that was actually verified.
        parts.push("--path-as-is".to_owned());
        parts.push(format!(
            "--url \"http://${{TARGET_HOST}}:{port}{}\"",
            shell_double_quote_contents(&target)
        ));
    } else {
        // An absolute-form request target (`GET http://host/path HTTP/1.1`), sent as is.
        parts.push(format!("--url \"http://${{TARGET_HOST}}:{port}\""));
        parts.push(format!("--request-target {}", shell_quote(&target)));
    }
    let multipart = body
        .as_deref()
        .and_then(|body| curl_multipart(&attempt.headers, body));
    parts.extend(attempt.headers.iter().filter_map(|(name, value)| {
        if multipart.is_some() && name.eq_ignore_ascii_case("content-type") {
            None
        } else {
            Some(format!(
                "--header {}",
                shell_quote(&format!("{name}: {value}"))
            ))
        }
    }));
    if let Some(form) = &multipart {
        parts.extend(form.args.clone());
    } else if let Some(body) = body {
        parts.push(format!("--data-raw {}", shell_quote(&body)));
    }
    let command = parts.join(" \\\n  ");
    if multipart.as_ref().is_some_and(|form| form.has_file) {
        format!(
            "printf %s {} > /tmp/jsspector-upload.bin\n{command}",
            shell_quote("jsspector-upload")
        )
    } else {
        command
    }
}

fn append_oracle_filter(command: String, attempt: &Attempt) -> String {
    match &attempt.signal {
        Signal::CrossOriginCredentialed(_) => format!(
            "{command} --dump-header - --output /dev/null | grep -i -E '^(HTTP/|access-control-allow-)'"
        ),
        // The proof is in the headers: print the status line and the redirect target.
        Signal::RedirectsTo(_) => format!(
            "{command} --dump-header - --output /dev/null | grep -i -E '^(HTTP/|location:)'"
        ),
        Signal::ComputedResponse { expected, .. } => {
            format!("{command} | grep -F -m 1 -o -- {}", shell_quote(expected))
        }
        Signal::Base64FileRead { encoded_prefix, .. } => format!(
            "{command} | grep -E -m 1 -o -- {} | base64 -d",
            shell_quote(&format!("{encoded_prefix}[A-Za-z0-9+/=]*"))
        ),
        _ => command,
    }
}

/// A self-contained reproduction for a second-order HTTP finding. The write can rotate the
/// application's session cookie, so the shell captures the genuine replacement from `Set-Cookie`
/// and carries it into the read that reaches the sink. Only the read body is printed.
fn stored_reproduction_command(write: &Attempt, read: &Attempt, port: u16) -> String {
    let mut write_command = raw_curl_command(write, port);
    write_command.push_str(
        " \\\n  --dump-header /tmp/jsspector-stored-poc.headers \\\n  --output /dev/null",
    );
    let mut unauthenticated_read = read.clone();
    unauthenticated_read
        .headers
        .retain(|(name, _)| !super::credential_header(name));
    let mut read_command = raw_curl_command(&unauthenticated_read, port);
    read_command.push_str(" \\\n  --header \"Cookie: $JSS_COOKIE\"");
    let read_command = append_oracle_filter(read_command, &unauthenticated_read);
    format!(
        "{write_command}\n\
JSS_COOKIE=\"$(sed -n 's/^[Ss]et-[Cc]ookie:[[:space:]]*\\([^;]*\\).*/\\1/p' /tmp/jsspector-stored-poc.headers | tail -n 1)\"; \\\n  test -n \"$JSS_COOKIE\";\n\
{read_command}"
    )
}

fn shell_double_quote_contents(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('`', "\\`")
        .replace('$', "\\$")
}

/// Rewrites the ephemeral loopback marker URL used by the local verifier to the same public
/// placeholder emitted for Docker's `jss-marker` hostname. The port is intentionally discovered
/// from the generated value: it is reserved per run and must never leak into a reusable PoC.
fn replace_local_marker_url(value: &str, token: &str, replacement: &str) -> String {
    let mut out = value
        .replace(&format!("http://jss-marker/{token}"), replacement)
        .replace(
            &format!("http%3A%2F%2Fjss-marker%2F{token}"),
            "http%3A%2F%2FCALLBACK_HOST",
        );
    for (prefix, separator) in [
        ("http://0x7f000001:", "/"),
        ("http%3A%2F%2F0x7f000001%3A", "%2F"),
    ] {
        while let Some(start) = out.find(prefix) {
            let tail = &out[start + prefix.len()..];
            let Some(token_at) = tail.find(&format!("{separator}{token}")) else {
                break;
            };
            let end = start + prefix.len() + token_at + separator.len() + token.len();
            let encoded_replacement = if separator == "%2F" {
                "http%3A%2F%2FCALLBACK_HOST"
            } else {
                replacement
            };
            out.replace_range(start..end, encoded_replacement);
        }
    }
    out
}

struct CurlMultipart {
    args: Vec<String>,
    has_file: bool,
}

/// Convert the verifier's canonical multipart body back into readable, copyable curl form
/// arguments for advisory evidence. Malformed or external MIME bodies fall back to data-raw.
fn curl_multipart(headers: &[(String, String)], body: &str) -> Option<CurlMultipart> {
    let content_type = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))?
        .1
        .as_str();
    let boundary = content_type
        .split(';')
        .map(str::trim)
        .find_map(|part| part.strip_prefix("boundary="))?
        .trim_matches('"');
    if boundary.is_empty() || !content_type.starts_with("multipart/form-data") {
        return None;
    }
    let delimiter = format!("--{boundary}");
    let mut args = Vec::new();
    let mut has_file = false;
    for raw in body.split(&delimiter).skip(1) {
        let raw = raw.trim_start_matches("\r\n");
        if raw.starts_with("--") || raw.trim().is_empty() {
            continue;
        }
        let (head, contents) = raw.split_once("\r\n\r\n")?;
        let contents = contents.strip_suffix("\r\n").unwrap_or(contents);
        let disposition = head.lines().find(|line| {
            line.to_ascii_lowercase()
                .starts_with("content-disposition:")
        })?;
        let name = disposition_parameter(disposition, "name")?;
        if !safe_mime_parameter(&name) {
            return None;
        }
        if let Some(file) = disposition_parameter(disposition, "filename") {
            // A file that holds the attack is written into the command, a filler comes from the disk.
            let filler = file == "jsspector-upload.bin";
            has_file |= filler;
            let content_type = head
                .lines()
                .find_map(|line| {
                    line.split_once(':').and_then(|(key, value)| {
                        key.eq_ignore_ascii_case("content-type")
                            .then(|| value.trim())
                    })
                })
                .unwrap_or("application/octet-stream");
            let holds = if filler {
                "@/tmp/jsspector-upload.bin".to_owned()
            } else {
                let text = contents.replace('\\', "\\\\").replace('"', "\\\"");
                format!("\"{text}\"")
            };
            args.push(format!(
                "--form {}",
                shell_quote(&format!(
                    "{name}={holds};filename={file};type={content_type}"
                ))
            ));
        } else {
            args.push(format!(
                "--form {}",
                shell_quote(&format!("{name}={contents}"))
            ));
        }
    }
    (!args.is_empty()).then_some(CurlMultipart { args, has_file })
}

fn disposition_parameter(line: &str, wanted: &str) -> Option<String> {
    line.split(';').skip(1).find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        key.eq_ignore_ascii_case(wanted)
            .then(|| value.trim().trim_matches('"').to_owned())
    })
}

fn safe_mime_parameter(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'[' | b']')
        })
}

pub(super) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

impl Session {
    fn container_running(&self, name: &str) -> bool {
        match &self.runtime {
            Runtime::Docker => docker(&["inspect", "-f", "{{.State.Running}}", name])
                .map(|out| out.trim() == "true")
                .unwrap_or(false),
            Runtime::Local { process, .. } if name == self.app => {
                let mut process = process.borrow_mut();
                let Some(child) = process.as_mut() else {
                    return false;
                };
                let group = child.id();
                child.try_wait().is_ok_and(|status| status.is_none())
                    || local_process_group_running(group)
            }
            Runtime::Local { .. } => false,
        }
    }

    /// More of the app's own log than [`Self::tail_logs`] keeps for a skip reason: a validator's
    /// report of every rejected setting can run longer than that tail.
    fn long_tail_logs(&self) -> String {
        match &self.runtime {
            Runtime::Docker => Command::new("docker")
                .args(["logs", "--tail", "300", &self.app])
                .output()
                .map(|o| {
                    let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
                    s.push_str(&String::from_utf8_lossy(&o.stderr));
                    s
                })
                .unwrap_or_default(),
            Runtime::Local { log, .. } => std::fs::read_to_string(log)
                .map(|text| tail(&text, 300))
                .unwrap_or_default(),
        }
    }

    /// The variables the sandbox's own datastores set for the app; they always win.
    fn service_env_names(&self) -> Vec<String> {
        self.db_env
            .iter()
            .chain(&self.redis_env)
            .chain(&self.service_env)
            .map(|(name, _)| name.clone())
            .collect()
    }

    fn tail_logs(&self, name: &str) -> String {
        match &self.runtime {
            Runtime::Docker => tail_logs(name),
            Runtime::Local { log, .. } if name == self.app => std::fs::read_to_string(log)
                .map(|text| tail(&text, 50))
                .unwrap_or_default(),
            Runtime::Local { marker_log, .. } if name == self.marker => {
                std::fs::read_to_string(marker_log)
                    .map(|text| tail(&text, 50))
                    .unwrap_or_default()
            }
            Runtime::Local { .. } => String::new(),
        }
    }

    /// Reads a local process's final log only after its descendants have had a short opportunity to
    /// flush their stack trace. Package-manager launchers can exit a few milliseconds before the
    /// Node child finishes writing the error; classifying the partial log misses safe startup
    /// retries that depend on stack frames and makes the same checkout timing-dependent under load.
    fn settled_tail_logs(&self, name: &str) -> String {
        if matches!(&self.runtime, Runtime::Local { .. }) {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        self.tail_logs(name)
    }

    /// Removes the app, the marker service, the network and the image. Safe to call twice.
    pub fn teardown(&mut self) {
        if self.torn_down {
            return;
        }
        self.torn_down = true;
        // A fix attempt the caller did not get to undo must not leave the checkout changed.
        if let Err(error) = self.restore_files() {
            eprintln!("jsspector: {error}");
        }
        match &self.runtime {
            Runtime::Docker => {
                let own = [
                    Some(&self.app),
                    Some(&self.marker),
                    self.xss_browser.as_ref(),
                ];
                let services = [self.db.as_ref(), self.redis.as_ref()];
                let containers = own.into_iter().chain(services).flatten();
                let containers = containers.chain(self.sql.iter().map(|(container, _)| container));
                let containers: Vec<&str> = containers.map(String::as_str).collect();
                remove_containers(&containers);
                let networks = self
                    .benign_network
                    .iter()
                    .map(|network| network.name.as_str());
                let mut remove = vec!["network", "rm", self.network.as_str()];
                remove.extend(networks);
                let _ = docker(&remove);
                let clean = self.clean_image.as_ref();
                let clean = clean.and_then(|image| image.built.get());
                let changed = format!("{}{}", self.tag, runtime::OF_A_CHANGE);
                let changed = self.built_by_image.then_some(&changed);
                let images = std::iter::once(&self.tag).chain(clean.into_iter().flatten());
                let mut remove = vec!["rmi", "-f"];
                remove.extend(images.chain(changed).map(String::as_str));
                let _ = docker(&remove);
            }
            Runtime::Local {
                log,
                process,
                services,
                service_dirs,
                marker_log,
                created_files,
                ..
            } => {
                if let Some(mut child) = process.borrow_mut().take() {
                    stop_local_process(&mut child);
                }
                for mut child in services.borrow_mut().drain(..) {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                let _ = std::fs::remove_file(log);
                let _ = std::fs::remove_file(marker_log);
                routes::remove_tables();
                for path in created_files {
                    let _ = std::fs::remove_file(path);
                }
                for dir in service_dirs.iter() {
                    let _ = std::fs::remove_dir_all(dir);
                }
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.teardown();
    }
}

// Runtime provisioning, launch discovery and controller helpers live in `sandbox/runtime.rs`.
#[cfg(test)]
mod tests;
