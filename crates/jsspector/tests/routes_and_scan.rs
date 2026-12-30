//! End-to-end tests of `jsspector routes` and cross-file `jsspector scan` on temporary trees.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn run(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_jsspector"))
        .args(args)
        .env_remove("RAYON_NUM_THREADS")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn write(root: &Path, rel: &str, contents: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, contents).unwrap();
}

/// An Express app that mounts a router from another file, which calls a service in a third.
fn app(root: &Path) {
    write(
        root,
        "src/app.js",
        "const express = require('express');\nconst users = require('./routes/users');\n\
         const app = express();\napp.use('/api/v1', requireAuth, users);\n\
         app.use('/health', require('./routes/health'));\nmodule.exports = app;\n",
    );
    write(
        root,
        "src/routes/users.js",
        "const router = require('express').Router();\nconst svc = require('../services/users');\n\
         router.get('/users/:id', (req, res) => svc.find(req.query.name));\n\
         router.post('/users', (req, res) => res.json(req.body.email));\nmodule.exports = router;\n",
    );
    write(
        root,
        "src/routes/health.js",
        "const express = require('express');\nconst r = express.Router();\nr.get('/', (req, res) => res.end());\nmodule.exports = r;\n",
    );
    write(
        root,
        "src/services/users.js",
        "const db = require('../db');\nexports.find = function find(name) {\n  \
         return db.query(\"SELECT * FROM users WHERE name = '\" + name + \"'\");\n};\n",
    );
    write(root, "src/db.js", "module.exports = { query() {} };\n");
    // A client-side call is not a route.
    write(
        root,
        "client/api.js",
        "export const load = () => $http.get('/api/v1/users', { params: {} });\n",
    );
}

#[test]
fn routes_follow_mounts_across_files_and_export_openapi() {
    let dir = tempfile::tempdir().unwrap();
    app(dir.path());
    let root = dir.path().to_str().unwrap();
    let routes = run(&["routes", "--json", root]);
    let list: Vec<(String, String)> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["method"].as_str().unwrap().to_owned(),
                r["path"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(
        list.contains(&("GET".into(), "/api/v1/users/{id}".into())),
        "{list:?}"
    );
    assert!(
        list.contains(&("POST".into(), "/api/v1/users".into())),
        "{list:?}"
    );
    assert!(list.contains(&("GET".into(), "/health".into())), "{list:?}");
    assert_eq!(list.len(), 3, "client calls are not routes: {list:?}");
    let get = routes
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["path"] == "/api/v1/users/{id}")
        .unwrap();
    assert_eq!(get["inputs"][0], "query.name");

    let openapi = run(&["routes", "--openapi", root]);
    assert_eq!(openapi["openapi"], "3.1.0");
    let op = &openapi["paths"]["/api/v1/users/{id}"]["get"];
    let params: Vec<&str> = op["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(params, ["id", "name"]);
    assert!(openapi["paths"]["/api/v1/users"]["post"]["requestBody"].is_object());
}

#[test]
fn self_describing_route_definition_modules_are_entry_points() {
    // A convention where each route lives in its own module exporting `{ method, path, handler }`,
    // and an index file registers them in a loop (`app[def.method](def.path, def.handler)`). The
    // exported handler must be an anonymous HTTP entry at that method and path even though the
    // registration call names neither.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "server/index.js",
        "const express = require('express');\nconst defs = require('./apis');\n\
         const app = express();\napp.use(express.json());\n\
         for (const def of defs) { app[def.method](def.path, def.handler); }\napp.listen(3000);\n",
    );
    write(
        root,
        "server/apis/index.js",
        "module.exports = [require('./download')];\n",
    );
    write(
        root,
        "server/apis/download.js",
        "const request = { method: 'post', path: '/api/download' };\n\
         module.exports = {\n  method: request.method,\n  path: request.path,\n\
         \x20 handler: async (req, res) => {\n    const { items } = req.body || {};\n\
         \x20   for (let i = 0; i < items.length; i += 1) {\n      const item = items[i];\n\
         \x20     if (item.kind === 'remote') { await fetch(item.target); }\n    }\n\
         \x20   res.end();\n  },\n};\n",
    );
    let path = root.to_str().unwrap();
    let routes = run(&["routes", "--json", path]);
    let list: Vec<(String, String)> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["method"].as_str().unwrap().to_owned(),
                r["path"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(
        list.contains(&("POST".into(), "/api/download".into())),
        "{list:?}"
    );
    // The SSRF inside the handler links to that entry rather than being left unreachable.
    let report = run(&["scan", "--json", path]);
    let ssrf = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == "ssrf")
        .expect("ssrf finding");
    assert_eq!(ssrf["entry"], "POST /api/download");
}

#[test]
fn scan_links_a_route_to_a_sink_two_files_away() {
    let dir = tempfile::tempdir().unwrap();
    app(dir.path());
    let report = run(&["scan", "--json", dir.path().to_str().unwrap()]);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["class"], "sql-injection");
    assert_eq!(findings[0]["file"], "src/routes/users.js");
    assert_eq!(findings[0]["sink"]["file"], "src/services/users.js");
    // What issue trackers show: a readable title, the sink's location, a description, the fix.
    assert_eq!(
        findings[0]["title"],
        "SQL injection in GET /api/v1/users/{id}: req.query reaches db.query"
    );
    assert_eq!(findings[0]["resource"], "src/services/users.js:3");
    let description = findings[0]["description"].as_str().unwrap();
    assert!(
        description.starts_with("Data from `req.query` (http) is concatenated into an SQL query: `db.query`. It is reachable from `GET /api/v1/users/{id}` by any logged-in user.\n\n"),
        "{description}"
    );
    // The excerpt: one bullet per file in flow order (the route, then the service it calls),
    // each line annotated with its step; the sink with the two lines above it.
    let affected = findings[0]["affected"].as_str().unwrap();
    let routes = affected.find("- `src/routes/users.js`").expect(affected);
    let service = affected.find("- `src/services/users.js`").expect(affected);
    assert!(routes < service, "{affected}");
    assert!(
        affected.contains("router.get('/users/:id', (req, res) => svc.find(req.query.name));"),
        "{affected}"
    );
    assert!(
        affected.contains("// [1] entry: GET /api/v1/users/{id}, logged-in users"),
        "{affected}"
    );
    assert!(
        affected.contains("exports.find = function find(name) {"),
        "{affected}"
    );
    assert!(
        affected.contains("// [") && affected.contains("] VULNERABLE: req.query reaches db.query"),
        "{affected}"
    );
    assert!(
        findings[0]["remediation"]
            .as_str()
            .is_some_and(|r| r.contains("placeholders") || r.contains("parameter")),
        "{}",
        findings[0]["remediation"]
    );
}

#[test]
fn a_middleware_factory_mount_links_its_sink_to_the_use_entry() {
    // `app.use('/mcp', createMcpProxy(base))` mounts the request handler the factory *returns*
    // (`return function mcpProxy(req, res) { ... }`), not a sub-router. The SSRF sink inside that
    // handler must be attributed to a drivable `USE /mcp` entry, otherwise verification has no entry
    // point to send to and the finding is only reported statically.
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/app.js",
        "const express = require('express');\n\
         const { createMcpProxy } = require('./middlewares/mcp-proxy');\n\
         const app = express();\n\
         app.use('/mcp', createMcpProxy(process.env.MCP_URL));\n\
         module.exports = app;\n",
    );
    write(
        root,
        "src/middlewares/mcp-proxy.js",
        "const http = require('http');\n\
         function createMcpProxy(targetBase) {\n\
           const base = new URL(targetBase);\n\
           return function mcpProxy(req, res) {\n\
             const target = new URL(req.originalUrl, base);\n\
             const upstream = http.request(target, { method: req.method }, (r) => r.pipe(res));\n\
             req.pipe(upstream);\n\
           };\n\
         }\n\
         module.exports = { createMcpProxy };\n",
    );

    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let has_use = routes
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["method"] == "USE" && r["path"] == "/mcp");
    assert!(has_use, "no USE /mcp entry: {routes:?}");

    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = report["findings"].as_array().unwrap();
    let ssrf = findings
        .iter()
        .find(|f| f["class"] == "ssrf")
        .unwrap_or_else(|| panic!("no SSRF finding: {findings:?}"));
    assert_eq!(ssrf["file"], "src/middlewares/mcp-proxy.js");
    assert_eq!(ssrf["entry"], "USE /mcp", "{ssrf:?}");
    assert_eq!(ssrf["source"]["expr"], "req.originalUrl");
    assert_eq!(ssrf["sink"]["api"], "http.request");
}

#[test]
fn versioned_dynamic_mounts_link_anonymous_default_routers_and_class_instances() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "server/routes.js",
        "export default async function routes(app) {\n\
         for (const v of app.get('apiVersions')) {\n\
           const { default: router } = await import(`./apis/v${v}/router.js`);\n\
           app.use(`/api/v${v}`, router);\n\
         }\n}\n",
    );
    write(
        root,
        "server/apis/v2/router.js",
        "import express from 'express';\n\
         import files from './files/router.js';\n\
         export default express.Router().use('/files', files);\n",
    );
    write(
        root,
        "server/apis/v2/files/router.js",
        "import express from 'express';\n\
         import controller from './controller.js';\n\
         export default express.Router().get('/:name', controller.read);\n",
    );
    write(
        root,
        "server/apis/v2/files/controller.js",
        "import fs from 'fs';\n\
         class Controller {\n\
           read(req, res) { return fs.readFile(req.params.name, () => res.end()); }\n\
         }\n\
         export default new Controller();\n",
    );

    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    assert!(
        routes
            .as_array()
            .unwrap()
            .iter()
            .any(|route| { route["method"] == "GET" && route["path"] == "/api/v2/files/{name}" }),
        "{routes}"
    );

    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["class"] == "path-traversal")
        .expect("the class-instance handler should remain linked to its full route");
    assert_eq!(finding["entry"], "GET /api/v2/files/{name}");
}

#[test]
fn commonjs_exported_class_instances_link_controller_methods_to_routes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "app.js",
        "const express = require('express');\n\
         const controller = require('./controller');\n\
         express().post('/disease-detect', controller.detect);\n",
    );
    write(
        root,
        "controller.js",
        "const axios = require('axios');\n\
         class Controller {\n\
           async detect(req, res) { return axios.get(req.body.imageUrl); }\n\
         }\n\
         module.exports = new Controller();\n",
    );

    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["class"] == "ssrf")
        .expect("the CommonJS class-instance handler should be linked");
    assert_eq!(finding["entry"], "POST /disease-detect");
    assert_eq!(finding["function"], "Controller.detect");
}

#[test]
fn an_inline_handler_on_a_prefixed_router_links_to_its_route() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A router's own prefix (`new Hono().basePath('/api')`, `new Router({ prefix })`) belongs in
    // the route's path, but the inline handler must still resolve to the function the walk named,
    // so a finding inside it gets the route as its entry point (and verification can drive it).
    write(
        root,
        "app/api/[[...route]]/route.js",
        "import { Hono } from 'hono';\n\
         import { handle } from 'hono/vercel';\n\
         const app = new Hono().basePath('/api');\n\
         app.get('/auth/callback', async (c) => {\n\
           const reason = c.req.query('error_description');\n\
           return c.html(`<p>${reason}</p>`);\n\
         });\n\
         export const GET = handle(app);\n",
    );
    write(
        root,
        "koa/files.js",
        "const fs = require('fs');\n\
         const Router = require('@koa/router');\n\
         const router = new Router({ prefix: '/v1' });\n\
         router.get('/files', (ctx) => { ctx.body = fs.readFileSync(ctx.query.name); });\n\
         module.exports = router;\n",
    );
    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = report["findings"].as_array().unwrap();
    let xss = findings
        .iter()
        .find(|finding| finding["class"] == "xss")
        .expect("the reflected query value should reach c.html");
    assert_eq!(xss["entry"], "GET /api/auth/callback", "{xss}");
    let traversal = findings
        .iter()
        .find(|finding| finding["class"] == "path-traversal")
        .expect("the query value should reach readFileSync");
    assert_eq!(traversal["entry"], "GET /v1/files", "{traversal}");
}

#[test]
fn a_route_template_resolves_a_destructured_default_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // The mount prefix is a factory option with a literal default (`const {prefix = '/base'} =
    // options`) interpolated into the route template (`router.route(`${prefix}/*name`)`). The
    // default is the path the router serves when mounted with no options, so the finding's entry
    // must carry that segment instead of dropping the interpolation — otherwise verification drives
    // the wrong URL and the live reproduction 404s.
    write(
        root,
        "server.js",
        "const path = require('path');\n\
         module.exports = function make(options = {}) {\n\
           const router = require('express').Router();\n\
           const {prefix = '/base'} = options;\n\
           router.route(`${prefix}/*name`).get((req, res) => {\n\
             res.sendFile(path.normalize('/srv' + req.url));\n\
           });\n\
           return router;\n\
         };\n",
    );
    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = report["findings"].as_array().unwrap();
    let traversal = findings
        .iter()
        .find(|finding| finding["class"] == "path-traversal")
        .expect("req.url should reach res.sendFile");
    assert_eq!(traversal["entry"], "GET /base/{name}", "{traversal}");
}

#[test]
fn a_module_worker_default_export_is_an_http_entry_point() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A Cloudflare/Deno/Bun module worker: the default export's `fetch` method serves every path of
    // the origin, so a request-URL value that chooses the outbound host of `fetch` is an
    // unauthenticated SSRF reachable from the whole origin.
    write(
        root,
        "worker.js",
        "export default {\n\
         async fetch(request) {\n\
           const url = new URL(request.url);\n\
           const base = 'https://example.com/';\n\
           const target = new URL(url.pathname, base);\n\
           return fetch(target);\n\
         }\n};\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    assert!(
        routes
            .as_array()
            .unwrap()
            .iter()
            .any(|route| { route["method"] == "ANY" && route["path"] == "/" }),
        "{routes}"
    );
    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["class"] == "ssrf")
        .expect("the module worker's fetch sink should be found");
    assert_eq!(finding["entry"], "ANY /");

    // A plain data object whose `fetch` property is a value, not a handler, is not a worker entry.
    let other = tempfile::tempdir().unwrap();
    write(
        other.path(),
        "config.js",
        "export default { fetch: 'https://example.com/data' };\n",
    );
    let routes = run(&["routes", "--json", other.path().to_str().unwrap()]);
    assert_eq!(routes.as_array().unwrap().len(), 0, "{routes}");
}

#[test]
fn a_vercel_filesystem_function_default_export_is_an_http_entry_point() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // A Vercel edge function: a single-argument web handler default-exported from an `api/` directory.
    // The file's location gives the route path (`/api/proxy`), and a request-URL value that chooses the
    // outbound host of `fetch` is an unauthenticated SSRF reachable from that route.
    write(
        root,
        "api/proxy.js",
        "export const config = { runtime: 'edge' };\n\
         export default async function handler(req) {\n\
           const url = new URL(req.url);\n\
           const targetUrl = url.searchParams.get('url');\n\
           const response = await fetch(targetUrl);\n\
           return new Response(await response.blob());\n\
         }\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    assert!(
        routes
            .as_array()
            .unwrap()
            .iter()
            .any(|route| { route["method"] == "ANY" && route["path"] == "/api/proxy" }),
        "{routes}"
    );
    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["class"] == "ssrf")
        .expect("the edge function's fetch sink should be found");
    assert_eq!(finding["entry"], "ANY /api/proxy");

    // A default-exported component under a non-`api/` tree is not a filesystem function route.
    let other = tempfile::tempdir().unwrap();
    write(
        other.path(),
        "src/pages/About.jsx",
        "export default function About(props) { return null; }\n",
    );
    let routes = run(&["routes", "--json", other.path().to_str().unwrap()]);
    assert_eq!(routes.as_array().unwrap().len(), 0, "{routes}");
}

#[test]
fn provider_resource_routes_use_the_deployed_metadata_prefix() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "apps/widget/metadata.json",
        r#"{"name":"deployed-widget"}"#,
    );
    write(
        dir.path(),
        "apps/widget/server.js",
        "const axios = require('axios');\n\
         module.exports = (core, proc) => ({ init() {\n\
           const { app } = core;\n\
           app.post(proc.resource('/fetch'), async (req, res) => {\n\
             res.send(await axios.get(req.body.url));\n\
           });\n\
         }});\n",
    );
    let root = dir.path().to_str().unwrap();
    let routes = run(&["routes", "--json", root]);
    assert_eq!(routes[0]["path"], "/apps/deployed-widget/fetch", "{routes}");

    let report = run(&["scan", "--json", root]);
    let finding = &report["findings"][0];
    assert_eq!(finding["entry"], "POST /apps/deployed-widget/fetch");
}

#[test]
fn nestjs_controllers_route_and_injected_services_are_followed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/users/users.controller.ts",
        "import { Controller, Get, Query, UseGuards } from '@nestjs/common';\n\
         import { UsersService } from './users.service';\n\
         @Controller('users')\nexport class UsersController {\n  constructor(private readonly users: UsersService) {}\n\
         @Get('search')\n  search(@Query('q') q: string) { return this.users.find(q); }\n\
         @UseGuards(AuthGuard)\n  @Get(':id')\n  one(@Query('id') id: string) { return id; }\n}\n",
    );
    write(
        root,
        "src/users/users.service.ts",
        "export class UsersService {\n  constructor(private readonly db: any) {}\n\
         find(q: string) { return this.db.query(`SELECT * FROM users WHERE name = '${q}'`); }\n}\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let list: Vec<(String, String, String)> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["method"].as_str().unwrap().to_owned(),
                r["path"].as_str().unwrap().to_owned(),
                r["auth"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(
        list.contains(&("GET".into(), "/users/search".into(), "none-detected".into())),
        "{list:?}"
    );
    assert!(
        list.contains(&("GET".into(), "/users/{id}".into(), "user".into())),
        "{list:?}"
    );

    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["class"], "sql-injection");
    assert_eq!(findings[0]["sink"]["file"], "src/users/users.service.ts");
}

#[test]
fn route_tables_helpers_fastify_graphql_and_trpc_are_inventoried() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "server.js",
        "const express = require('express');\nconst router = express.Router();\n\
         const routes = [\n  { method: 'get', path: '/a', handler: listA },\n  { method: 'post', path: '/b', handler: makeB },\n];\n\
         routes.forEach((r) => router[r.method](r.path, r.handler));\n\
         for (const r of [{ method: 'delete', path: '/c', handler: delC }]) { router[r.method](r.path, r.handler); }\n\
         function add(path, handler) { router.put(path, handler); }\nadd('/d', putD);\n\
         const fastify = require('fastify')();\nfastify.route({ method: 'PATCH', url: '/e', handler: async (request, reply) => 1 });\n\
         const resolvers = { Query: { user(parent, args) { return args.id; } } };\n\
         const appRouter = t.router({ getUser: t.procedure.input(z.string()).query(({ input }) => input) });\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let list: Vec<String> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {}",
                r["method"].as_str().unwrap(),
                r["path"].as_str().unwrap()
            )
        })
        .collect();
    for expected in [
        "GET /a",
        "POST /b",
        "PUT /d",
        "PATCH /e",
        "QUERY user",
        "TRPC.QUERY getUser",
    ] {
        assert!(
            list.iter().any(|r| r == expected),
            "{expected} missing from {list:?}"
        );
    }
}

#[test]
fn ir_lowers_modules_and_links_calls_across_files() {
    let dir = tempfile::tempdir().unwrap();
    app(dir.path());
    let ir = run(&["ir", dir.path().to_str().unwrap()]);
    let modules = ir["modules"].as_array().unwrap();
    let service = modules
        .iter()
        .find(|m| m["file"] == "src/services/users.js")
        .unwrap();
    let find = service["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "find")
        .unwrap();
    assert_eq!(find["params"][0], "name");
    assert_eq!(find["flows"][0]["to"]["kind"], "sink");
    assert_eq!(find["flows"][0]["to"]["class"], "sql-injection");
    let routes = modules
        .iter()
        .find(|m| m["file"] == "src/routes/users.js")
        .unwrap();
    let svc = routes["imports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["local"] == "svc")
        .unwrap();
    assert_eq!(svc["resolved"], "src/services/users.js");
    let edges = &ir["call_graph"]["edges"];
    let callees = edges["src/routes/users.js#GET /users/:id"]
        .as_array()
        .unwrap();
    assert!(
        callees.iter().any(|c| c == "src/services/users.js#find"),
        "{callees:?}"
    );
    assert!(ir["call_graph"]["cross_module"].as_u64().unwrap() >= 1);
}

#[test]
fn workspace_packages_and_barrels_are_followed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "packages/components/package.json",
        r#"{ "name": "acme-components", "main": "dist/index.js" }"#,
    );
    write(
        root,
        "packages/components/src/index.ts",
        "export * from './storage';\n",
    );
    write(
        root,
        "packages/components/src/storage.ts",
        "import fs from 'fs';\nimport path from 'path';\n\
         export const streamFile = (id: string, name: string) => fs.createReadStream(path.join('/data', id, name));\n",
    );
    write(
        root,
        "packages/server/package.json",
        r#"{ "name": "acme-server" }"#,
    );
    write(
        root,
        "packages/server/src/controller.ts",
        "import { streamFile } from 'acme-components';\n\
         export const download = (req: any, res: any) => streamFile(req.query.id, req.query.name).pipe(res);\n",
    );
    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["class"], "path-traversal");
    assert_eq!(
        findings[0]["sink"]["file"],
        "packages/components/src/storage.ts"
    );
}

#[test]
fn a_field_one_request_stores_is_a_source_where_another_request_reads_it_back() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "package.json",
        r#"{"dependencies":{"express":"4","sequelize":"6"}}"#,
    );
    write(
        root,
        "src/app.js",
        "const express = require('express');\nconst { updateProfile } = require('./update');\n\
         const { showProfile } = require('./show');\nconst { badge } = require('./badge');\n\
         const app = express();\napp.post('/profile', updateProfile);\napp.get('/profile', showProfile);\n\
         app.get('/badge', badge);\napp.listen(3000);\n",
    );
    // The write: the username arrives in one request and is saved on the record.
    write(
        root,
        "src/update.js",
        "const { User } = require('./models');\n\
         exports.updateProfile = async (req, res) => {\n  const user = await User.findByPk(req.session.id);\n  \
         await user.update({ username: req.body.username });\n  res.end();\n};\n",
    );
    // The read: a later request loads the record and evaluates the stored value.
    write(
        root,
        "src/show.js",
        "const { User } = require('./models');\n\
         exports.showProfile = async (req, res) => {\n  const user = await User.findByPk(req.session.id);\n  \
         res.send(String(eval(user.username)));\n};\n",
    );
    // A field no request stores, and a value that is not a loaded record, are not sources.
    write(
        root,
        "src/badge.js",
        "const { User } = require('./models');\n\
         exports.badge = async (req, res) => {\n  const user = await User.findByPk(1);\n  \
         const local = { username: 'x' };\n  res.send(String(eval(user.createdBy) + eval(local.username)));\n};\n",
    );
    write(
        root,
        "src/models.js",
        "exports.User = { findByPk() {}, update() {} };\n",
    );
    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    let finding = &findings[0];
    assert_eq!(finding["class"], "code-injection");
    assert_eq!(finding["file"], "src/show.js");
    assert_eq!(finding["source"]["kind"], "stored");
    assert!(
        finding["title"].as_str().unwrap().contains("GET /profile"),
        "{finding}"
    );
    // The request that saves the value is named, with the data it saves.
    assert_eq!(finding["stored_by"]["entry"], "POST /profile", "{finding}");
    assert_eq!(finding["stored_by"]["expr"], "req.body.username");
    assert_eq!(finding["stored_by"]["file"], "src/update.js");
    assert_eq!(finding["stored_by"]["line"], 4);
}

#[test]
fn a_stored_value_proven_scalar_at_the_write_cannot_carry_a_nosql_operator_at_the_read() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "package.json",
        r#"{"dependencies":{"express":"4","mongoose":"7"}}"#,
    );
    write(
        root,
        "src/app.js",
        "const express = require('express');\nconst app = express();\n\
         app.post('/save', require('./save'));\napp.get('/load', require('./load'));\n\
         app.listen(3000);\n",
    );
    // The write proves `boardId` is a plain string before saving it: `check` (Meteor-style) narrows
    // it, so it can never be an operator object (`{ \"$ne\": null }`) by the time it is stored.
    write(
        root,
        "src/save.js",
        "const { Board } = require('./models');\n\
         module.exports = async (req, res) => {\n  const boardId = req.body.boardId;\n  \
         check(boardId, String);\n  await Board.updateOne({ _id: 1 }, { boardId });\n  res.end();\n};\n",
    );
    // The read passes it straight into a query selector: an operator object would be a NoSQL
    // injection, but the write side already ruled that out.
    write(
        root,
        "src/load.js",
        "const { Board } = require('./models');\n\
         module.exports = async (req, res) => {\n  const run = await Board.findOne({ _id: 1 });\n  \
         const other = await Board.findOne({ _id: run.boardId });\n  res.json(other);\n};\n",
    );
    write(
        root,
        "src/models.js",
        "exports.Board = { findOne() {}, updateOne() {} };\n",
    );
    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = report["findings"].as_array().unwrap();
    assert!(
        findings.iter().all(|f| f["class"] != "nosql-injection"),
        "a value proven scalar at the write must not be flagged: {findings:?}"
    );
}

/// The `_id` of a record that was read is one that the store made or took: never `{ "$ne": null }`.
#[test]
fn the_id_of_a_stored_record_is_no_operator() {
    let found = |field: &str| {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "package.json",
            r#"{"dependencies":{"express":"4","mongoose":"7"}}"#,
        );
        write(
            root,
            "app.js",
            &format!(
                "const app = require('express')();\nconst {{ Member }} = require('./models');\n\
                 app.post('/save', async (req, res) => {{ await Member.create({{ {field}: req.body.value }}); res.end(); }});\n\
                 app.delete('/old', async (req, res) => {{\n  const found = await Member.findOne({{ old: true }});\n  \
                 await Member.findByIdAndDelete(found.{field});\n  res.end();\n}});\n"
            ),
        );
        write(root, "models.js", "exports.Member = connect('member');\n");
        finding_entries(root).len()
    };
    assert_eq!(found("parent"), 1);
    assert_eq!(found("_id"), 0);
}

#[test]
fn route_helpers_across_files_build_paths_and_factories_mount_their_router() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // Forum-style helpers: the path is built from a parameter, the method can be one too.
    write(
        root,
        "src/routes/helpers.js",
        "const helpers = module.exports;\n\
         helpers.setupPageRoute = function (router, name, controller) {\n  router.get(name, controller);\n  router.get(`/api${name}`, controller);\n};\n\
         helpers.setupApiRoute = function (router, verb, name, controller) {\n  router[verb](name, controller);\n};\n",
    );
    write(
        root,
        "src/routes/write/users.js",
        "const router = require('express').Router();\nconst routeHelpers = require('../helpers');\nconst { setupApiRoute } = routeHelpers;\n\
         module.exports = function () {\n  setupApiRoute(router, 'get', '/:uid', controllers.get);\n  setupApiRoute(router, 'delete', '/:uid', controllers.del);\n  return router;\n};\n",
    );
    write(
        root,
        "src/routes/write/index.js",
        "const express = require('express');\nconst router = express.Router();\nrouter.use('/api/v3/users', require('./users')());\nmodule.exports = router;\n",
    );
    write(
        root,
        "src/routes/index.js",
        "const helpers = require('./helpers');\nconst { setupPageRoute } = helpers;\n\
         function mainRoutes(app) {\n  setupPageRoute(app, '/login', controllers.login);\n  setupPageRoute(app, '/search', controllers.search);\n}\n\
         module.exports = mainRoutes;\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let list: Vec<String> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {}",
                r["method"].as_str().unwrap(),
                r["path"].as_str().unwrap()
            )
        })
        .collect();
    for expected in [
        "GET /api/v3/users/{uid}",
        "DELETE /api/v3/users/{uid}",
        "GET /login",
        "GET /api/login",
        "GET /api/search",
    ] {
        assert!(
            list.iter().any(|r| r == expected),
            "{expected} missing from {list:?}"
        );
    }
}

#[test]
fn routes_registered_on_a_router_handed_down_through_registrars_keep_the_mount_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // The app mounts the product of a registrar that hands its router parameter on to one
    // registrar per feature file, each adding its routes to that same router.
    write(
        root,
        "src/server.js",
        "const express = require('express');\nconst routes = require('./routes');\n\
         const app = express();\nconst router = express.Router();\n\
         app.use('/api', routes(router));\napp.listen(3000);\n",
    );
    write(
        root,
        "src/routes/index.js",
        "const files = require('./files');\nconst notes = require('./notes');\n\
         module.exports = (router) => {\n  files(router);\n  notes(router);\n  return router;\n};\n",
    );
    write(
        root,
        "src/routes/files.js",
        "const controller = require('../controllers/files');\n\
         module.exports = (router) => {\n  router.route('/download').post(controller.fetch);\n};\n",
    );
    write(
        root,
        "src/routes/notes.js",
        "module.exports = function (router) {\n  router.get('/v2/info', (req, res) => res.send('ok'));\n};\n",
    );
    write(
        root,
        "src/controllers/files.js",
        "exports.fetch = (req, res) => res.sendFile(req.body.path);\n",
    );
    // A registrar called with a router of its own module, with no mount above it, keeps its path.
    write(
        root,
        "src/admin.js",
        "const express = require('express');\nconst notes = require('./routes/notes');\n\
         const admin = express();\nnotes(admin);\nadmin.listen(4000);\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let list: Vec<String> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {}",
                r["method"].as_str().unwrap(),
                r["path"].as_str().unwrap()
            )
        })
        .collect();
    for expected in ["POST /api/download", "GET /api/v2/info", "GET /v2/info"] {
        assert!(
            list.iter().any(|r| r == expected),
            "{expected} missing from {list:?}"
        );
    }
    // The registration reached through the mounted router is not also reported without its prefix.
    assert!(
        !list.iter().any(|r| r == "POST /download"),
        "unprefixed duplicate in {list:?}"
    );
}

#[test]
fn nest_prefixes_from_imported_enums_through_tsconfig_paths_and_controller_auth_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "server/tsconfig.json",
        "{\n  \"compilerOptions\": { \"baseUrl\": \"./\", \"paths\": { \"src/*\": [\"./src/*\"], }, },\n}\n",
    );
    write(
        root,
        "server/src/enum.ts",
        "export enum RouteKey {\n  Asset = 'assets',\n  User = 'users',\n}\n",
    );
    write(
        root,
        "server/src/controllers/asset.controller.ts",
        "import { Controller, Get } from '@nestjs/common';\nimport { RouteKey } from 'src/enum';\n\
         @Controller(RouteKey.Asset)\nexport class AssetController {\n  @Get(':id')\n  get() {}\n}\n",
    );
    write(
        root,
        "server/src/controllers/auth.controller.ts",
        "import { RestController, Get, Post } from '@n8n/decorators';\n\
         @RestController()\nexport class AuthController {\n  @Post('/login', { skipAuth: true })\n  login() {}\n  @Get('/login')\n  current() {}\n}\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let list: Vec<(String, String, String)> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["method"].as_str().unwrap().to_owned(),
                r["path"].as_str().unwrap().to_owned(),
                r["auth"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert!(
        list.contains(&("GET".into(), "/assets/{id}".into(), "none-detected".into())),
        "{list:?}"
    );
    assert!(
        list.contains(&("POST".into(), "/login".into(), "none-detected".into())),
        "{list:?}"
    );
    assert!(
        list.contains(&("GET".into(), "/login".into(), "user".into())),
        "{list:?}"
    );
}

#[test]
fn findings_get_their_entry_point_and_the_route_auth_from_mounts_in_other_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "app.js",
        "const express = require('express');\nconst admin = require('./admin');\nconst app = express();\n\
         app.use('/admin', requireAdmin, admin);\nmodule.exports = app;\n",
    );
    write(
        root,
        "admin.js",
        "const router = require('express').Router();\nconst { exec } = require('child_process');\n\
         const ping = (req, res) => exec('ping -c 1 ' + req.query.host);\n\
         router.get('/ping', ping);\nmodule.exports = router;\n",
    );
    let report = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["entry"], "GET /admin/ping");
    assert_eq!(findings[0]["auth"], "admin");
    // Admin-only: critical command injection reported one level lower.
    assert_eq!(findings[0]["severity"], "high");
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    assert_eq!(routes[0]["auth"], "admin");
}

/// Middleware applies to the routes registered after it, on that router only.
#[test]
fn middleware_auth_follows_registration_order_and_router() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "app.js",
        "const express = require('express');\nconst { exec } = require('child_process');\n\
         const app = express();\n\
         app.get('/run', (req, res) => { exec('ls ' + req.query.dir); });\n\
         app.use(requireAdmin);\n\
         app.get('/admin/stats', (req, res) => res.send('ok'));\n",
    );
    write(
        root,
        "routes.js",
        "const express = require('express');\nconst { exec } = require('child_process');\n\
         function adminRoutes() { const router = express.Router(); router.use(requireAdmin); \
         router.get('/stats', (req, res) => res.send('ok')); return router; }\n\
         function publicRoutes() { const router = express.Router(); \
         router.get('/open', (req, res) => { exec('ls ' + req.query.dir); }); return router; }\n\
         module.exports = { adminRoutes, publicRoutes };\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let auth = |path: &str| -> String {
        routes
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == path)
            .map(|r| r["auth"].as_str().unwrap().to_owned())
            .unwrap_or_default()
    };
    assert_eq!(auth("/run"), "none-detected");
    assert_eq!(auth("/admin/stats"), "admin");
    assert_eq!(auth("/open"), "none-detected");
    assert_eq!(auth("/stats"), "admin");
    let report = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    for finding in report["findings"].as_array().unwrap() {
        assert_eq!(finding["auth"], "none-detected", "{finding}");
        assert_eq!(finding["severity"], "critical", "{finding}");
    }
}

#[test]
fn named_route_middleware_is_reachable_in_order_without_duplicate_routes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "app.js",
        "const express = require('express');\nconst { exec } = require('child_process');\n\
         const app = express();\n\
         function before(req, res, next) { exec('before ' + req.query.cmd); next(); }\n\
         function requireAdmin(req, res, next) { next(); }\n\
         function after(req, res) { exec('after ' + req.query.cmd); res.end(); }\n\
         app.get('/chain', before, requireAdmin, after);\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    assert_eq!(routes.as_array().unwrap().len(), 1, "{routes}");
    assert_eq!(routes[0]["path"], "/chain");
    assert_eq!(routes[0]["handler"], "after");
    assert_eq!(routes[0]["auth"], "admin");

    let report = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{findings:?}");
    let before = findings.iter().find(|f| f["function"] == "before").unwrap();
    assert_eq!(before["entry"], "GET /chain");
    assert_eq!(before["auth"], "none-detected");
    assert_eq!(before["severity"], "critical");
    let after = findings.iter().find(|f| f["function"] == "after").unwrap();
    assert_eq!(after["entry"], "GET /chain");
    assert_eq!(after["auth"], "admin");
    assert_eq!(after["severity"], "high");
}

#[test]
fn dynamically_loaded_controller_namespace_links_route_and_auth_to_findings() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "routes.js",
        "const express = require('express');\nconst app = express();\n\
         const router = express.Router();\nconst ctrl = require('./controller');\n\
         app.use(checkAuth);\nrouter.post('/subscribe/delete', ctrl.Douban.delete);\n\
         app.use('/api', router);\n",
    );
    write(
        root,
        "controller/index.js",
        "const fs = require('fs');\nconst path = require('path');\n\
         for (const file of fs.readdirSync(__dirname)) {\n  if (file !== 'index.js') {\n\
         const Ctrl = require(path.join(__dirname, file));\n\
         module.exports[file.split('.')[0]] = new Ctrl();\n  }\n}\n",
    );
    write(
        root,
        "controller/Douban.js",
        "const { execSync } = require('child_process');\n\
         class Douban { delete(req, res) { execSync(req.body.command); res.end(); } }\n\
         module.exports = Douban;\n",
    );

    let report = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let finding = &report["findings"].as_array().unwrap()[0];
    assert_eq!(finding["entry"], "POST /api/subscribe/delete");
    assert_eq!(finding["auth"], "user");
}

/// A helper reached from a public and an admin route is public; same-path inline handlers on two
/// routers of one file stay apart.
#[test]
fn findings_take_the_weakest_auth_among_reaching_routes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "app.js",
        "const express = require('express');\nconst { exec } = require('child_process');\n\
         const app = express();\n\
         function runReport(req) { exec('report ' + req.query.name); }\n\
         app.post('/admin/report', requireAdmin, (req, res) => { runReport(req); });\n\
         app.get('/public/report', (req, res) => { runReport(req); });\n\
         const publicRouter = express.Router();\nconst settingsRouter = express.Router();\n\
         publicRouter.get('/', (req, res) => { exec('ls ' + req.query.d); });\n\
         settingsRouter.get('/', requireAdmin, (req, res) => res.send('ok'));\n\
         app.use('/public', publicRouter);\napp.use('/settings', settingsRouter);\n",
    );
    let report = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{findings:?}");
    for finding in findings {
        assert_eq!(finding["severity"], "critical", "{finding}");
        assert_eq!(finding["auth"], "none-detected", "{finding}");
    }
    let entries: Vec<&str> = findings
        .iter()
        .map(|f| f["entry"].as_str().unwrap())
        .collect();
    assert!(entries.contains(&"GET /public/report"), "{entries:?}");
    assert!(entries.contains(&"GET /public"), "{entries:?}");
}

/// Path-less mounts keep prefixes; mounted routers, setup middleware and non-auth guards are no
/// authentication.
#[test]
fn mounts_without_paths_and_what_is_not_auth() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "users.js",
        "const router = require('express').Router();\n\
         router.get('/users', (req, res) => res.end());\nmodule.exports = router;\n",
    );
    write(
        root,
        "api.js",
        "const router = require('express').Router();\nconst users = require('./users');\n\
         router.use(users);\nrouter.get('/health', (req, res) => res.end());\nmodule.exports = router;\n",
    );
    write(
        root,
        "adminRouter.js",
        "const router = require('express').Router();\n\
         router.get('/admin/stats', (req, res) => res.end());\nmodule.exports = router;\n",
    );
    write(
        root,
        "app.js",
        "const express = require('express');\nconst session = require('express-session');\n\
         const passport = require('passport');\nconst adminRouter = require('./adminRouter');\n\
         const app = express();\napp.use(session({ secret: 'k' }));\napp.use(passport.initialize());\n\
         app.use(adminRouter);\napp.use('/api/v1', requireAuth, require('./api'));\n\
         app.get('/search', (req, res) => res.end());\n",
    );
    write(
        root,
        "auth.controller.ts",
        "@Controller('auth')\nexport class AuthController {\n\
         @UseGuards(ThrottlerGuard)\n@Post('login')\nlogin(@Body() body) {}\n\
         @UseGuards(AdminGuard)\n@Get('purge')\npurge() {}\n}\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let auth = |path: &str| -> String {
        routes
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == path)
            .map(|r| r["auth"].as_str().unwrap().to_owned())
            .unwrap_or_else(|| format!("missing {path}"))
    };
    assert_eq!(auth("/api/v1/users"), "user");
    assert_eq!(auth("/api/v1/health"), "user");
    assert_eq!(auth("/search"), "none-detected");
    assert_eq!(auth("/admin/stats"), "none-detected");
    assert_eq!(auth("/auth/login"), "none-detected");
    assert_eq!(auth("/auth/purge"), "admin");
}

/// `app.use('/api', jwt())` guards the routes registered after it under `/api` only.
#[test]
fn path_scoped_middleware_guards_its_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "app.js",
        "const express = require('express');\nconst app = express();\n\
         app.get('/api/early', (req, res) => res.end());\n\
         app.use(urljoin(settings.route, 'api'), expressJwt({ secret: 'x' }));\n\
         app.get(urljoin(settings.route, 'api/state'), (req, res) => res.end());\n\
         app.get('/apiary', (req, res) => res.end());\napp.get('/', (req, res) => res.end());\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let auth = |path: &str| -> String {
        routes
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == path)
            .map(|r| r["auth"].as_str().unwrap().to_owned())
            .unwrap_or_else(|| format!("missing {path}"))
    };
    assert_eq!(auth("/api/state"), "user");
    assert_eq!(auth("/api/early"), "none-detected");
    assert_eq!(auth("/apiary"), "none-detected");
    assert_eq!(auth("/"), "none-detected");
}

/// Calls into other files are linked through the export tables: two hops, default and aliased
/// exports, CommonJS shapes, barrels and instances of imported classes; never to a same-named
/// function that is not the one exported.
#[test]
fn calls_link_through_export_tables() {
    let shell = "import { exec } from 'child_process';\n";
    let route = |import: &str, call: &str| {
        format!(
            "import express from 'express';\n{import}\nconst app = express();\n\
             app.get('/run', (req, res) => {{ {call}; res.end(); }});\n"
        )
    };
    // (label, files, expected findings)
    type Case<'a> = (&'a str, Vec<(&'a str, String)>, usize);
    let cases: Vec<Case<'_>> = vec![
        (
            "two hops",
            vec![
                ("routes.ts", route("import { runIt } from './services';", "runIt(req.query.cmd as string)")),
                ("services.ts", "import { execute } from './shell';\nexport function runIt(cmd: string) { return execute(cmd); }\n".to_owned()),
                ("shell.ts", format!("{shell}export function execute(c: string) {{ exec('ls ' + c); }}\n")),
            ],
            1,
        ),
        (
            "default export",
            vec![
                ("app.ts", route("import run from './shell';", "run(req.query.cmd as string)")),
                ("shell.ts", format!("{shell}export default function runCommand(c: string) {{ exec('ls ' + c); }}\n")),
            ],
            1,
        ),
        (
            "commonjs function",
            vec![
                ("app.js", "const express = require('express');\nconst runCommand = require('./shell');\nconst app = express();\napp.get('/run', (req, res) => { runCommand(req.query.cmd); res.end(); });\n".to_owned()),
                ("shell.js", "const { exec } = require('child_process');\nmodule.exports = function runCommand(c) { exec('ls ' + c); };\n".to_owned()),
            ],
            1,
        ),
        (
            "barrel alias",
            vec![
                ("app.ts", route("import { run } from './lib';", "run(req.query.cmd as string)")),
                ("lib/index.ts", "export { runCommand as run } from './shell';\n".to_owned()),
                ("lib/shell.ts", format!("{shell}export function runCommand(c: string) {{ exec('ls ' + c); }}\n")),
            ],
            1,
        ),
        (
            "instance of an imported class",
            vec![
                ("app.ts", route("import { ShellService } from './shell';\nconst shell = new ShellService();", "shell.run(req.query.cmd as string)")),
                ("shell.ts", format!("{shell}export class ShellService {{ run(c: string) {{ exec('ls ' + c); }} }}\n")),
            ],
            1,
        ),
        (
            "barrel name collision",
            vec![
                ("app.ts", route("import { normalize } from './utils';", "res.json(normalize(req.query.n as string))")),
                ("utils/index.ts", "export * from './files';\nexport * from './strings';\n".to_owned()),
                ("utils/files.ts", "import * as fs from 'fs';\nfunction normalize(p: string) { return fs.readFileSync('/d/' + p, 'utf8'); }\nexport function loadAll(l: string[]) { return l.map((p) => normalize(p)); }\n".to_owned()),
                ("utils/strings.ts", "export function normalize(s: string) { return s.trim(); }\n".to_owned()),
            ],
            0,
        ),
        (
            "local function shadowing an imported method",
            vec![
                ("app.js", "const express = require('express');\nconst { exec } = require('child_process');\nconst users = require('./users');\nconst app = express();\nfunction find(p) { exec('find /var -name ' + p); }\napp.get('/u', (req, res) => { res.json(users.find(req.query.name)); });\napp.post('/m', (req, res) => { find('*.log'); res.end(); });\n".to_owned()),
                ("users.js", "const all = [];\nexports.find = function find(name) { return all.filter((u) => u.name === name); };\n".to_owned()),
            ],
            0,
        ),
    ];
    for (label, files, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in &files {
            write(dir.path(), path, text);
        }
        let report = run(&[
            "scan",
            "--json",
            "--min-severity",
            "low",
            dir.path().to_str().unwrap(),
        ]);
        let findings = report["findings"].as_array().unwrap();
        assert_eq!(findings.len(), expected, "{label}: {findings:?}");
        for finding in findings {
            assert_eq!(finding["class"], "command-injection", "{label}");
        }
    }
}

/// React 19 puts an error in the place of a `javascript:` URL, in every element that it makes: a link
/// with an attacker's address is a finding for an older React only. HTML goes in as before.
#[test]
fn links_of_react_19_are_no_script_sinks() {
    let component = "export function Card({ item }) {\n  return <a href={item.link}>x</a>;\n}\n\
        export function Note({ item }) {\n  return <p dangerouslySetInnerHTML={{ __html: item.html }} />;\n}\n\
        export function open(event) {\n  window.open(location.hash.slice(1));\n}\n";
    let apis = |files: &[(&str, &str)]| {
        let dir = tempfile::tempdir().unwrap();
        for (file, contents) in files {
            write(dir.path(), file, contents);
        }
        write(dir.path(), "web/src/card.jsx", component);
        let report = run(&["scan", "--format", "json", dir.path().to_str().unwrap()]);
        let mut apis: Vec<String> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["sink"]["api"].as_str().unwrap().to_owned())
            .collect();
        apis.sort();
        apis
    };
    let manifest = |version: &str| format!(r#"{{"dependencies":{{"react-dom":"{version}"}}}}"#);
    let all = ["<a href>", "dangerouslySetInnerHTML", "window.open"];
    let without_the_link = ["dangerouslySetInnerHTML", "window.open"];
    assert_eq!(apis(&[("web/package.json", &manifest("^18.3.1"))]), all);
    assert_eq!(apis(&[("web/package.json", &manifest("latest"))]), all);
    assert_eq!(
        apis(&[("web/package.json", &manifest("~19.1.0"))]),
        without_the_link
    );
    // A workspace that keeps its versions in one place, and one with two of them.
    let shared = manifest("catalog:");
    let catalog = "packages:\n  - web\ncatalog:\n  'react-dom': ^19.2.0\n";
    assert_eq!(
        apis(&[
            ("web/package.json", &shared),
            ("pnpm-workspace.yaml", catalog)
        ]),
        without_the_link
    );
    let two = "catalogs:\n  old:\n    react-dom: ^18.0.0\n  new:\n    react-dom: ^19.0.0\n";
    assert_eq!(
        apis(&[("web/package.json", &shared), ("pnpm-workspace.yaml", two)]),
        all
    );
}

/// Express 5 parses query strings with the simple parser (no objects): no NoSQL operator
/// injection through `req.query` there; a JSON body still can carry one.
#[test]
fn express_major_version_decides_whether_query_values_can_be_objects() {
    let app = "const express = require('express');\nconst app = express();\n\
               app.get('/q', async (req, res) => { res.json(await User.findOne({ email: req.query.email })); });\n\
               app.post('/b', async (req, res) => { res.json(await User.findOne({ email: req.body.email })); });\n";
    let count = |express: &str| -> usize {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "package.json",
            &format!(
                "{{\"name\": \"x\", \"dependencies\": {{\"express\": \"{express}\", \"mongoose\": \"^8.0.0\"}}}}"
            ),
        );
        write(dir.path(), "src/app.js", app);
        let report = run(&[
            "scan",
            "--json",
            "--min-severity",
            "low",
            dir.path().to_str().unwrap(),
        ]);
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["class"] == "nosql-injection")
            .count()
    };
    assert_eq!(count("^4.21.2"), 2);
    assert_eq!(count("^5.3.0"), 1);
    assert_eq!(count("latest"), 2);
}

/// Monorepo resolution and mounts through barrels: tsconfig `extends`, workspace packages
/// with build output on disk, `export *` barrels, `api.router` mounts, and routes added through
/// another file's helper on that file's router.
#[test]
fn monorepo_links_and_mounts_through_barrels() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    // Nx-style path alias declared in the base config, inherited through `extends`.
    write(
        root,
        "tsconfig.base.json",
        "{ \"compilerOptions\": { \"baseUrl\": \".\", \"paths\": { \"@acme/shell\": [\"libs/shell/src/index.ts\"] } } }",
    );
    write(
        root,
        "apps/api/tsconfig.json",
        "{ \"extends\": \"../../tsconfig.base.json\", \"compilerOptions\": { \"outDir\": \"dist\" } }",
    );
    write(
        root,
        "libs/shell/src/index.ts",
        "import { exec } from 'child_process';\nexport function run(c: string) { exec('ls ' + c); }\n",
    );
    // A workspace package whose `main` is build output: resolved to its sources.
    write(
        root,
        "packages/db/package.json",
        "{ \"name\": \"@acme/db\", \"main\": \"dist/esm/index.js\", \"types\": \"dist/types/index.d.ts\" }",
    );
    write(
        root,
        "packages/db/dist/esm/index.js",
        "exports.query = function query() {};\n",
    );
    write(
        root,
        "packages/db/src/index.ts",
        "export function query(sql: string) { return pool.query(sql); }\n",
    );
    write(
        root,
        "apps/api/src/app.ts",
        "import express from 'express';\nimport { run } from '@acme/shell';\nimport { query } from '@acme/db';\n\
         import * as routes from './routes';\nconst app = express();\n\
         app.get('/run', (req, res) => { run(req.query.c as string); });\n\
         app.get('/q', (req, res) => { query('SELECT * FROM t WHERE id = ' + req.query.id); });\n\
         app.use('/api', requireLogin, routes.router);\n",
    );
    write(
        root,
        "apps/api/src/routes/index.ts",
        "export * from './users';\n",
    );
    write(
        root,
        "apps/api/src/routes/users.ts",
        "import express from 'express';\nexport const router = express.Router();\n\
         export function addRoute(path: string, handler: any) { router.get(path, handler); }\n\
         router.get('/users/:id', (req, res) => res.end());\n",
    );
    write(
        root,
        "apps/api/src/extra.ts",
        "import express from 'express';\nimport { addRoute } from './routes/users';\n\
         const router = express.Router();\naddRoute('/reports', listReports);\n",
    );
    let report = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let mut found: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["class"].as_str().unwrap().to_owned())
        .collect();
    found.sort();
    assert_eq!(found, ["command-injection", "sql-injection"], "{report}");
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let auth = |path: &str| -> String {
        routes
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"] == path)
            .map(|r| r["auth"].as_str().unwrap().to_owned())
            .unwrap_or_else(|| format!("missing {path}"))
    };
    assert_eq!(auth("/api/users/{id}"), "user");
    assert_eq!(auth("/api/reports"), "user");
}

/// TypeScript `import x = require()` and inline `require('./m').f()` link like any import.
#[test]
fn import_equals_and_inline_requires_link() {
    for (name, app) in [
        (
            "app.ts",
            "import shell = require('./shell');\nimport express = require('express');\n\
             const app = express();\napp.get('/r', (req, res) => { shell.run(req.query.c as string); });\n",
        ),
        (
            "app.js",
            "const app = require('express')();\n\
             app.get('/r', (req, res) => { require('./shell').run(req.query.c); });\n",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), name, app);
        write(
            dir.path(),
            if name.ends_with(".ts") {
                "shell.ts"
            } else {
                "shell.js"
            },
            "const { exec } = require('child_process');\nfunction run(c) { exec('ls ' + c); }\nmodule.exports = { run };\n",
        );
        let report = run(&[
            "scan",
            "--json",
            "--min-severity",
            "low",
            dir.path().to_str().unwrap(),
        ]);
        assert_eq!(
            report["findings"].as_array().unwrap().len(),
            1,
            "{name}: {report}"
        );
    }
}

#[test]
fn router_factories_and_next_export_forms_are_routes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "server/app.ts",
        "import express from 'express';\nimport users from './users';\nimport * as routes from './routes';\n\
         const app = express();\n\
         function makeAdmin() {\n  const r = express.Router();\n  r.get('/stats', (req, res) => res.end());\n  return r;\n}\n\
         app.use('/users', users());\napp.use('/v2', routes.items());\napp.use('/admin', makeAdmin());\n",
    );
    write(
        root,
        "server/users.ts",
        "import { Router } from 'express';\nexport default function users() {\n  const router = Router();\n  \
         router.get('/:id', (req, res) => res.json(req.params.id));\n  return router;\n}\n",
    );
    write(
        root,
        "server/routes.ts",
        "import { Router } from 'express';\nexport function items() {\n  const router = Router();\n  \
         router.post('/items', (req, res) => res.end());\n  return router;\n}\n",
    );
    // NextAuth-style re-exported handlers.
    write(
        root,
        "web/app/api/auth/[...nextauth]/route.ts",
        "import NextAuth from 'next-auth';\nconst handler = NextAuth({});\nexport { handler as GET, handler as POST };\n",
    );
    // pages/api: an anonymous default export, and a wrapped one.
    write(
        root,
        "web/pages/api/items.ts",
        "import db from '../../lib/db';\nexport default async (req, res) => {\n  \
         await db.query(\"SELECT * FROM items WHERE id = '\" + req.query.id + \"'\");\n  res.end();\n};\n",
    );
    write(
        root,
        "web/pages/api/me.ts",
        "async function handler(req, res) {\n  res.json({});\n}\nexport default withAuth(handler);\n",
    );
    // Not routes: a default export in an app route file, a named GET in pages/api.
    write(
        root,
        "web/app/api/legacy/route.ts",
        "export default function handler(req, res) {}\n",
    );
    write(
        root,
        "web/pages/api/named.ts",
        "export function GET(request) { return null; }\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let list: Vec<String> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {} {}",
                r["method"].as_str().unwrap(),
                r["path"].as_str().unwrap(),
                r["auth"].as_str().unwrap()
            )
        })
        .collect();
    for expected in [
        "GET /users/{id} none-detected",
        "POST /v2/items none-detected",
        "GET /admin/stats none-detected",
        "GET /api/auth/{nextauth} none-detected",
        "POST /api/auth/{nextauth} none-detected",
        "ANY /api/items none-detected",
        "ANY /api/me user",
    ] {
        assert!(
            list.iter().any(|r| r == expected),
            "{expected} missing from {list:?}"
        );
    }
    for absent in ["/api/legacy", "/api/named"] {
        assert!(
            !list.iter().any(|r| r.contains(absent)),
            "{absent} should not be a route: {list:?}"
        );
    }
    let scan = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = scan["findings"].as_array().unwrap();
    assert!(
        findings
            .iter()
            .any(|f| f["class"] == "sql-injection" && f["entry"] == "ANY /api/items"),
        "{findings:?}"
    );
}

#[test]
fn next_middleware_auth_guards_file_routes_and_honors_public_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "web/src/middleware.ts",
        "import { NextResponse } from 'next/server';\n\
         export const config = { matcher: ['/((?!api/auth|_next/static|favicon.ico).*)'] };\n\
         export function middleware(request) {\n\
           const session = request.cookies.get('session');\n\
           if (!session?.value) return NextResponse.redirect(new URL('/api/auth/login', request.url));\n\
           return NextResponse.next();\n\
         }\n",
    );
    write(
        root,
        "web/src/app/api/fetch/route.ts",
        "export async function GET(request) {\n\
           const url = new URL(request.url).searchParams.get('url');\n\
           return Response.json(await (await fetch(url)).text());\n\
         }\n",
    );
    write(
        root,
        "web/src/app/api/auth/proxy/route.ts",
        "export async function GET(request) {\n\
           const url = new URL(request.url).searchParams.get('url');\n\
           return Response.json(await (await fetch(url)).text());\n\
         }\n",
    );
    write(
        root,
        "web/src/server.ts",
        "const app = require('express')();\n\
         app.get('/express', (req, res) => res.send(req.query.value));\n",
    );
    write(
        root,
        "locale/src/middleware.ts",
        "import { NextResponse } from 'next/server';\n\
         export function middleware(request) {\n\
           const locale = request.cookies.get('locale')?.value || 'en';\n\
           return NextResponse.redirect(new URL('/' + locale + request.nextUrl.pathname, request.url));\n\
         }\n",
    );
    write(
        root,
        "locale/src/app/api/translate/route.ts",
        "export async function GET(request) {\n\
           const url = new URL(request.url).searchParams.get('url');\n\
           return Response.json(await (await fetch(url)).text());\n\
         }\n",
    );

    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let auth = |path: &str| {
        routes
            .as_array()
            .unwrap()
            .iter()
            .find(|route| route["path"] == path)
            .unwrap()["auth"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(auth("/api/fetch"), "user");
    assert_eq!(auth("/api/auth/proxy"), "none-detected");
    assert_eq!(auth("/express"), "none-detected");
    assert_eq!(auth("/api/translate"), "none-detected");

    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = report["findings"].as_array().unwrap();
    let protected = findings
        .iter()
        .find(|finding| finding["entry"] == "GET /api/fetch")
        .unwrap();
    let public = findings
        .iter()
        .find(|finding| finding["entry"] == "GET /api/auth/proxy")
        .unwrap();
    assert_eq!(protected["auth"], "user");
    assert_eq!(public["auth"], "none-detected");
}

/// Express registration methods return their router, so a module exporting the result of
/// `router.all(...)` (or a chain rooted at a router variable) exports that router, and its
/// routes take the prefix the importing app mounts it under.
#[test]
fn exported_registration_call_is_the_router_under_its_mount() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "app.js",
        "const express = require('express');\nconst app = express();\n\
         app.use('/v1', require('./routes/v1'));\napp.use('/v2', require('./routes/v2'));\n\
         module.exports = app;\n",
    );
    write(
        root,
        "routes/v1.js",
        "const router = require('express').Router();\nconst request = require('request');\n\
         module.exports = router.all('/fetch', (req, res) => {\n  const url = req.query.url;\n  \
         request({ url: url }, (error, response, body) => res.send(body));\n});\n",
    );
    write(
        root,
        "routes/v2.js",
        "const router = require('express').Router();\n\
         module.exports = router.get('/a', (req, res) => res.end()).post('/b', (req, res) => res.end());\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let list: Vec<String> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {}",
                r["method"].as_str().unwrap(),
                r["path"].as_str().unwrap()
            )
        })
        .collect();
    for expected in ["ALL /v1/fetch", "GET /v2/a", "POST /v2/b"] {
        assert!(
            list.contains(&expected.to_owned()),
            "{expected} not in {list:?}"
        );
    }
    assert!(!list.iter().any(|r| r == "ALL /fetch"), "{list:?}");

    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let ssrf = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["class"] == "ssrf")
        .expect("ssrf finding");
    assert_eq!(ssrf["entry"], "ALL /v1/fetch");
}

#[test]
fn route_shapes_array_paths_verb_first_chains_and_prefixes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/app.js",
        "const express = require('express');\nconst nodes = require('./nodes');\nconst { r } = require('./chained');\n\
         const app = express();\napp.use('/api/v1/node-load-method', nodes);\napp.use('/x', r);\n\
         app.route('/book').get(listBooks).post(requireAuth, createBook);\n\
         app.post('/secure', [validate, requireRole('admin')], (req, res) => res.end());\n\
         module.exports = app;\n",
    );
    write(
        root,
        "src/nodes.js",
        "const express = require('express');\nconst router = express.Router();\nconst ctl = require('./ctl');\n\
         router.post(['/', '/:name'], ctl.loadMethod);\nmodule.exports = router;\n",
    );
    write(
        root,
        "src/ctl.js",
        "const { exec } = require('child_process');\n\
         exports.loadMethod = async (req, res) => { exec('node ' + req.body.script); };\n",
    );
    write(
        root,
        "src/chained.js",
        "const { Router } = require('express');\n\
         exports.r = Router().post('/a', (req, res) => res.end()).post('/b', (req, res) => res.end());\n",
    );
    // parse-server style: verb first, on `this` in a router class.
    write(
        root,
        "src/routers/users.js",
        "class UsersRouter extends PromiseRouter {\n  mountRoutes() {\n    \
         this.route('GET', '/users', (req) => this.handleFind(req));\n    \
         this.route('POST', '/users/:objectId', (req) => this.handleUpdate(req));\n    \
         this.route('/not-a-route');\n    cache.route('GET', key);\n  }\n}\nmodule.exports = UsersRouter;\n",
    );
    write(
        root,
        "hono/index.ts",
        "import { Hono } from 'hono';\nconst app = new Hono();\nconst books = new Hono();\n\
         books.get('/', (c) => c.json([]));\napp.route('/books', books);\n\
         const api = new Hono().basePath('/api');\napi.get('/hello', (c) => c.text('hi'));\n",
    );
    write(
        root,
        "koa/index.js",
        "const Router = require('@koa/router');\nconst router = new Router({ prefix: '/v1' });\n\
         router.get('/users', (ctx) => {});\nconst other = new Router();\nother.prefix('/v2');\n\
         other.get('/items', (ctx) => {});\n",
    );
    write(
        root,
        "fastify/server.js",
        "const fastify = require('fastify')();\nfastify.register(require('./users'), { prefix: '/users' });\n",
    );
    write(
        root,
        "fastify/users.js",
        "module.exports = async function users(fastify, opts) {\n  fastify.get('/:id', async (request, reply) => ({}));\n};\n",
    );
    write(
        root,
        "nest/cats.controller.ts",
        "@Controller(['v1/cats', 'cats'])\nexport class CatsController {\n  @Get([':id', 'by-id/:id'])\n  findOne() {}\n}\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let list: Vec<String> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {} {}",
                r["method"].as_str().unwrap(),
                r["path"].as_str().unwrap(),
                r["auth"].as_str().unwrap()
            )
        })
        .collect();
    for expected in [
        "POST /api/v1/node-load-method none-detected",
        "POST /api/v1/node-load-method/{name} none-detected",
        "POST /x/a none-detected",
        "POST /x/b none-detected",
        "GET /book none-detected",
        "POST /book user",
        "POST /secure admin",
        "GET /users none-detected",
        "POST /users/{objectId} none-detected",
        "GET /books none-detected",
        "GET /api/hello none-detected",
        "GET /v1/users none-detected",
        "GET /v2/items none-detected",
        "GET /users/{id} none-detected",
        "GET /v1/cats/{id} none-detected",
        "GET /cats/by-id/{id} none-detected",
    ] {
        assert!(
            list.iter().any(|r| r == expected),
            "{expected} missing from {list:?}"
        );
    }
    for absent in ["/not-a-route", "ROUTE ", "/POST", "/GET"] {
        assert!(
            !list.iter().any(|r| r.contains(absent)),
            "{absent} should not be a route: {list:?}"
        );
    }
    let scan = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = scan["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["class"] == "command-injection"
            && f["entry"]
                .as_str()
                .is_some_and(|e| e.starts_with("POST /api/v1/node-load-method"))),
        "{findings:?}"
    );
}

#[test]
fn a_value_is_followed_across_six_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "route.js",
        "const s1 = require('./s1');\napp.get('/x', (req, res) => s1.go(req.query.x));\n\
         app.get('/y', (req, res) => s1.go(String(parseInt(req.query.y, 10))));\n",
    );
    for (i, next) in [(1, 2), (2, 3), (3, 4), (4, 5)] {
        write(
            root,
            &format!("s{i}.js"),
            &format!("const n = require('./s{next}');\nexports.go = (v) => n.go(v);\n"),
        );
    }
    write(
        root,
        "s5.js",
        "const { exec } = require('child_process');\nexports.go = (v) => exec('ls ' + v);\n",
    );
    let scan = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = scan["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["class"], "command-injection");
    assert_eq!(findings[0]["sink"]["file"], "s5.js");
    assert_eq!(findings[0]["entry"], "GET /x");
}

/// `.find()` is a MongoDB query only where the project has a MongoDB driver (or is a Meteor app);
/// elsewhere it is an ORM's or the app's own method.
#[test]
fn nosql_sinks_need_a_mongodb_project() {
    let app = "const express = require('express');\nconst app = express();\n\
               app.post('/b', async (req, res) => { res.json(await Shipment.find(req.body)); });\n";
    let count = |manifest: Option<(&str, &str)>, meteor: bool| -> usize {
        let dir = tempfile::tempdir().unwrap();
        if let Some((path, deps)) = manifest {
            write(
                dir.path(),
                path,
                &format!("{{\"name\": \"x\", \"dependencies\": {{{deps}}}}}"),
            );
        }
        if meteor {
            write(dir.path(), ".meteor/packages", "mongo\n");
        }
        write(dir.path(), "server/app.js", app);
        write(dir.path(), "server/core/db.js", "module.exports = {};\n");
        write(dir.path(), "other/keep.js", "module.exports = {};\n");
        let report = run(&["scan", "--json", dir.path().to_str().unwrap()]);
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["class"] == "nosql-injection")
            .count()
    };
    // A SQL app's own `find`.
    assert_eq!(
        count(
            Some((
                "package.json",
                "\"express\": \"^4.21.2\", \"mysql2\": \"^3.0.0\""
            )),
            false
        ),
        0
    );
    // A MongoDB driver, in the root manifest above a package without one.
    assert_eq!(
        count(Some(("package.json", "\"mongodb\": \"^6.0.0\"")), false),
        1
    );
    // A dependency in the file's package applies.
    assert_eq!(
        count(
            Some(("server/package.json", "\"mongodb\": \"^6.0.0\"")),
            false
        ),
        1
    );
    // A dependency in an unrelated monorepo sibling does not reclassify this app's method.
    assert_eq!(
        count(
            Some(("other/package.json", "\"mongodb\": \"^6.0.0\"")),
            false
        ),
        0
    );
    // A Meteor app's collections.
    assert_eq!(
        count(Some(("package.json", "\"express\": \"^4.21.2\"")), true),
        1
    );
    // No manifest at all: nothing is held back.
    assert_eq!(count(None, false), 1);
}

/// An ES5 class in another file: its constructor's fields reach a sink in a prototype method.
#[test]
fn es5_classes_link_across_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/RestWrite.js",
        "const { exec } = require('child_process');\n\
         function RestWrite(config, data) { this.config = config; this.data = data; }\n\
         RestWrite.prototype.execute = function () { return exec('ls ' + this.data.cmd); };\n\
         module.exports = RestWrite;\n",
    );
    write(
        root,
        "src/rest.js",
        "const RestWrite = require('./RestWrite');\n\
         app.post('/x', (req, res) => new RestWrite(CONFIG, req.body).execute());\n\
         app.post('/y', (req, res) => new RestWrite(CONFIG, { cmd: 'ls' }).execute());\n",
    );
    let scan = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = scan["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0]["class"], "command-injection");
    assert_eq!(findings[0]["entry"], "POST /x");
}

/// CommonJS namespaces (`module.exports = { users: require('./users') }`) and whole-module
/// re-exports (`module.exports = require('./impl')`) link calls through them.
#[test]
fn commonjs_namespaces_and_reexports_link() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/app.js",
        "const api = require('./api');\nconst idx = require('./idx');\n\
         app.post('/x/:type', (req, res) => api.users.gen(req, req.params));\n\
         app.post('/csv', (req, res) => api.users.gen(req, { type: 'csv' }));\n\
         app.get('/run', (req, res) => idx.run(req.query.x));\n",
    );
    write(
        root,
        "src/api/index.js",
        "module.exports = { users: require('./users') };\n",
    );
    write(
        root,
        "src/api/users.js",
        "exports.gen = async (c, { type }) => require('child_process').fork('./x-' + type + '.js');\n",
    );
    write(root, "src/idx.js", "module.exports = require('./impl');\n");
    write(
        root,
        "src/impl.js",
        "const { exec } = require('child_process');\nexports.run = (v) => exec('ls ' + v);\n",
    );
    let scan = run(&["scan", "--json", root.to_str().unwrap()]);
    let findings = scan["findings"].as_array().unwrap();
    let got: Vec<(String, String)> = findings
        .iter()
        .map(|f| {
            (
                f["class"].as_str().unwrap().to_owned(),
                f["entry"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    assert!(
        got.contains(&("path-traversal".to_owned(), "POST /x/{type}".to_owned())),
        "{got:?}"
    );
    assert!(
        got.contains(&("command-injection".to_owned(), "GET /run".to_owned())),
        "{got:?}"
    );
    assert!(!got.iter().any(|(_, e)| e == "POST /csv"), "{got:?}");
}

/// Instances of a class from another file: through a field set in the constructor, through
/// `new Svc().run()`, and through a TypeScript annotation.
#[test]
fn imported_instances_link_through_fields_new_and_annotations() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/svc.ts",
        "import { exec } from 'child_process';\nexport class Svc { run(x: string) { exec('ls ' + x); } }\n",
    );
    write(
        root,
        "src/ctl.ts",
        "import { Svc } from './svc';\n\
         class Ctl { private svc: Svc; constructor() { this.svc = new Svc(); } h(req: any) { this.svc.run(req.query.a); } }\n\
         const c = new Ctl();\n\
         app.get('/a', (req, res) => c.h(req));\n\
         app.get('/b', (req, res) => new Svc().run(req.query.b));\n\
         function go(s: Svc, v: string) { s.run(v); }\n\
         app.get('/c', (req, res) => go(make(), req.query.c));\n",
    );
    let scan = run(&["scan", "--json", root.to_str().unwrap()]);
    let found: Vec<(String, String)> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["class"] == "command-injection")
        .map(|f| {
            (
                f["function"].as_str().unwrap_or("").to_owned(),
                f["entry"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    // Through the field, in the controller's method, linked to its route through `c.h(req)`.
    assert!(
        found.iter().any(|(f, e)| f == "Ctl.h" && e == "GET /a"),
        "{found:?}"
    );
    for entry in ["GET /b", "GET /c"] {
        assert!(
            found.iter().any(|(_, e)| e == entry),
            "{entry} missing from {found:?}"
        );
    }
}

/// A call on a receiver typed with an abstract class (or interface) reaches the classes that
/// extend (or implement) it, and only those.
#[test]
fn calls_on_a_base_type_dispatch_to_its_implementations() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/base.ts",
        "export abstract class Mem { abstract get(id: string): any; }\nexport interface Store { put(k: string): void; }\n",
    );
    write(
        root,
        "src/mongo.ts",
        "import { Mem, Store } from './base';\n\
         export class MongoMem extends Mem { get(id: string) { return coll.findOne({ s: id }); } }\n\
         export class FileStore implements Store { put(k: string) { require('fs').writeFileSync('/data/' + k, ''); } }\n\
         export class Other { get(id: string) { return require('child_process').exec('ls ' + id); } }\n",
    );
    write(
        root,
        "src/svc.ts",
        "import { Mem, Store } from './base';\n\
         app.post('/m', async (req, res) => { const m: Mem = await load(); m.get(req.body.id); });\n\
         app.post('/s', async (req, res) => { const s: Store = pick(); s.put(req.body.k); });\n",
    );
    let scan = run(&["scan", "--json", root.to_str().unwrap()]);
    let found: Vec<(String, String)> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["class"].as_str().unwrap_or("").to_owned(),
                f["sink"]["file"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    assert!(
        found.contains(&("nosql-injection".to_owned(), "src/mongo.ts".to_owned())),
        "{found:?}"
    );
    assert!(
        found.contains(&("path-traversal".to_owned(), "src/mongo.ts".to_owned())),
        "{found:?}"
    );
    // `Other.get` shares the name but neither extends nor implements `Mem`.
    assert!(
        !found.iter().any(|(class, _)| class == "command-injection"),
        "{found:?}"
    );
}

/// Instances returned by functions in other files: a factory of several classes (the method
/// of each class it returns, and only those), a singleton accessor exported under another
/// name, `new this()` in a static factory, and a property every typed assignment in the
/// repository gives the same class.
#[test]
fn instances_returned_by_factories_singletons_and_typed_properties() {
    let tree = |root: &Path, conflicting: bool| {
        write(
            root,
            "src/a.js",
            "const { exec } = require('child_process');\nclass A { run(x) { exec('ls ' + x); } }\nmodule.exports = { A };\n",
        );
        write(
            root,
            "src/b.js",
            "const fs = require('fs');\nclass B { run(x) { fs.readFileSync('/data/' + x); } }\nmodule.exports = { B };\n",
        );
        write(
            root,
            "src/safe.js",
            "const { exec } = require('child_process');\nclass Safe { run(x) { exec('ls ' + parseInt(x, 10)); } }\nmodule.exports = { Safe };\n",
        );
        write(
            root,
            "src/factory.js",
            "const { A } = require('./a');\nconst { B } = require('./b');\nconst { Safe } = require('./safe');\n\
             function getClient(kind) { switch (kind) { case 'a': return new A(); default: return new B(); } }\n\
             function getSafe() { return new Safe(); }\nmodule.exports = { getClient, getSafe };\n",
        );
        write(
            root,
            "src/registry.ts",
            "import { exec } from 'child_process';\n\
             export class Registry {\n  private static instance: Registry;\n\
             static getInstance(): Registry { if (!Registry.instance) { Registry.instance = new Registry(); } return Registry.instance; }\n\
             add(cmd: string) { exec(cmd); }\n}\n\
             export class Maker { static create() { return new this(); } go(p: string) { require('fs').readFileSync(p); } }\n",
        );
        write(
            root,
            "src/config.js",
            "const { Registry, Maker } = require('./registry');\n\
             module.exports = { getRegistry: Registry.getInstance, makeOne: Maker.create };\n",
        );
        write(
            root,
            "src/db.js",
            "const { exec } = require('child_process');\nclass Database { find(w) { exec('grep ' + w); } }\nmodule.exports = { Database };\n",
        );
        write(
            root,
            "src/setup.js",
            "const { Database } = require('./db');\nfunction setup(config) { config.database = new Database(); }\nmodule.exports = { setup };\n",
        );
        if conflicting {
            write(
                root,
                "src/other.js",
                "const { Safe } = require('./safe');\nfunction init(o) { o.database = new Safe(); }\nmodule.exports = { init };\n",
            );
        }
        write(
            root,
            "src/query.js",
            "class Query { constructor(config) { this.config = config; } execute(w) { this.config.database.find(w); } }\nmodule.exports = { Query };\n",
        );
        write(
            root,
            "src/routes.js",
            "const { getClient, getSafe } = require('./factory');\n\
             const { getRegistry, makeOne } = require('./config');\nconst { Query } = require('./query');\n\
             app.get('/f', (req, res) => getClient(req.query.k).run(req.query.x));\n\
             app.get('/v', async (req, res) => { const c = await getClient('a'); c.run(req.query.v); });\n\
             app.get('/s', (req, res) => getSafe().run(req.query.s));\n\
             app.get('/r', (req, res) => getRegistry().add(req.query.r));\n\
             app.get('/n', (req, res) => makeOne().go(req.query.n));\n\
             app.get('/q', (req, res) => new Query(cfg).execute(req.query.q));\n",
        );
    };
    let found = |root: &Path| -> Vec<(String, String, String)> {
        let scan = run(&["scan", "--json", root.to_str().unwrap()]);
        scan["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                (
                    f["class"].as_str().unwrap_or("").to_owned(),
                    f["sink"]["file"].as_str().unwrap_or("").to_owned(),
                    f["entry"].as_str().unwrap_or("").to_owned(),
                )
            })
            .collect()
    };
    let dir = tempfile::tempdir().unwrap();
    tree(dir.path(), false);
    let got = found(dir.path());
    let has = |class: &str, file: &str, entry: &str| {
        got.iter()
            .any(|(c, f, e)| c == class && f == file && e == entry)
    };
    for (class, file, entry) in [
        ("command-injection", "src/a.js", "GET /f"),
        ("path-traversal", "src/b.js", "GET /f"),
        ("command-injection", "src/a.js", "GET /v"),
        ("command-injection", "src/registry.ts", "GET /r"),
        ("path-traversal", "src/registry.ts", "GET /n"),
        ("command-injection", "src/db.js", "GET /q"),
    ] {
        assert!(
            has(class, file, entry),
            "{class} {file} {entry} missing from {got:?}"
        );
    }
    // The factory that returns `Safe` reaches no sink.
    assert!(!got.iter().any(|(_, f, _)| f == "src/safe.js"), "{got:?}");
    // A property assigned two different classes is typed by neither.
    let dir = tempfile::tempdir().unwrap();
    tree(dir.path(), true);
    let got = found(dir.path());
    assert!(!got.iter().any(|(_, f, _)| f == "src/db.js"), "{got:?}");
    assert!(!got.iter().any(|(_, f, _)| f == "src/safe.js"), "{got:?}");
}

/// An MCP server reachable only over stdio answers the client that launched it: its tool
/// arguments are capped at medium. Served over HTTP too, they are not.
#[test]
fn stdio_only_mcp_servers_are_capped() {
    let server = |root: &Path, http: bool| {
        let extra = if http {
            "app.post('/mcp', async (req, res) => { const t = new StreamableHTTPServerTransport({}); await server.connect(t); });\n"
        } else {
            ""
        };
        write(
            root,
            "src/server.js",
            &format!(
                "const {{ Server }} = require('@modelcontextprotocol/sdk/server/index.js');\n\
                 const {{ StdioServerTransport }} = require('@modelcontextprotocol/sdk/server/stdio.js');\n\
                 const {{ exec }} = require('child_process');\n\
                 const server = new Server({{ name: 'x', version: '1' }}, {{ capabilities: {{}} }});\n\
                 server.setRequestHandler(CallToolRequestSchema, async (request) => {{ exec('git log ' + request.params.arguments.ref); }});\n\
                 server.connect(new StdioServerTransport());\n{extra}"
            ),
        );
    };
    for (http, expected) in [(false, "medium"), (true, "critical")] {
        let dir = tempfile::tempdir().unwrap();
        server(dir.path(), http);
        let scan = run(&[
            "scan",
            "--json",
            "--min-severity",
            "low",
            dir.path().to_str().unwrap(),
        ]);
        let severities: Vec<&str> = scan["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["source"]["kind"] == "mcp")
            .map(|f| f["severity"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(severities, vec![expected], "http: {http}");
    }
}

const MCP_SERVER: &str = "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n\
     import { exec } from 'node:child_process';\n\
     const server = new McpServer({ name: 'n', version: '1' });\n";
const RUN_COMMAND: &str = "async function runCommand({ cmd }) { exec(cmd); }\n";
const RUN_TOOL: &str =
    "{ name: 'run', inputSchema: { cmd: z.string() }, handler: async ({ cmd }) => { exec(cmd); } }";

/// The source kind and the entry of the command injections that a scan of `files` finds.
fn command_injections(files: &[(&str, String)]) -> Vec<(String, String)> {
    let dir = tempfile::tempdir().unwrap();
    for (rel, text) in files {
        write(dir.path(), rel, text);
    }
    let scan = run(&["scan", "--json", dir.path().to_str().unwrap()]);
    let text = |value: &Value| value.as_str().unwrap_or("").to_owned();
    scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["class"] == "command-injection")
        .map(|f| (text(&f["source"]["kind"]), text(&f["entry"])))
        .collect()
}

/// A server's tool is an entry with the tool's name however the project registers it: by its own
/// helper or registry, in a loop over definitions, looked up by a low-level server, as a class.
#[test]
fn an_mcp_tool_is_an_entry_however_it_is_registered() {
    let s = |body: &str| ("server.ts", format!("{MCP_SERVER}{body}"));
    let exec = |body: &str| format!("import {{ exec }} from 'node:child_process';\n{body}");
    let register = "for (const t of tools) server.registerTool(t.name, { inputSchema: t.inputSchema }, t.handler);\n";
    let forms: Vec<(&str, Vec<(&str, String)>)> = vec![
        (
            "a function given by name",
            vec![s(&format!(
                "{RUN_COMMAND}server.registerTool('run', {{}}, runCommand);\n"
            ))],
        ),
        (
            "a function of another file",
            vec![
                (
                    "run.ts",
                    exec(&format!("export {RUN_COMMAND}")),
                ),
                s("import { runCommand } from './run';\nserver.registerTool('run', {}, runCommand);\n"),
            ],
        ),
        (
            "a registry",
            vec![s(
                "registry.registerTool('run', {}, async ({ cmd }) => { exec(cmd); });\n",
            )],
        ),
        (
            "a bound method",
            vec![s(
                "const registerTool = server.registerTool.bind(server);\n\
                 registerTool('run', {}, async ({ cmd }) => { exec(cmd); });\n",
            )],
        ),
        (
            "a helper that is given the server",
            vec![
                (
                    "lib.ts",
                    "export function registerTool(server, name, options, run) { server.registerTool(name, options, run); }\n"
                        .to_owned(),
                ),
                s("import { registerTool } from './lib';\n\
                   registerTool(server, 'run', {}, async ({ cmd }) => { exec(cmd); });\n"),
            ],
        ),
        (
            "definitions in a loop",
            vec![s(&format!("const tools = [{RUN_TOOL}];\n{register}"))],
        ),
        (
            "a definition in another file",
            vec![
                ("run.ts", exec(&format!("export const run = {RUN_TOOL};\n"))),
                s(&format!(
                    "import {{ run }} from './run';\nconst tools = [run];\n{register}"
                )),
            ],
        ),
        (
            "a definition with a function given by name",
            vec![s(&format!(
                "{RUN_COMMAND}const tools = [{{ name: 'run', inputSchema: {{}}, handler: runCommand }}];\n{register}"
            ))],
        ),
        (
            "a definition inside another object",
            vec![s(
                "const tools = [{ definition: { name: 'run', inputSchema: {} }, handler: async ({ cmd }) => { exec(cmd); } }];\n\
                 for (const t of tools) server.registerTool(t.definition.name, t.definition, t.handler);\n",
            )],
        ),
        (
            "definitions by name",
            vec![s(
                "const tools = { run: { inputSchema: {}, handler: async ({ cmd }) => { exec(cmd); } } };\n\
                 for (const [name, t] of Object.entries(tools)) server.registerTool(name, t, t.handler);\n",
            )],
        ),
        (
            "a low-level server",
            vec![(
                "server.ts",
                exec(&format!(
                    "import {{ Server }} from '@modelcontextprotocol/sdk/server/index.js';\n\
                     const server = new Server({{ name: 'n', version: '1' }}, {{ capabilities: {{ tools: {{}} }} }});\n\
                     const tools = [{RUN_TOOL}];\n\
                     server.setRequestHandler(CallToolRequestSchema, async (request) => \
                     tools.find((t) => t.name === request.params.name).handler(request.params.arguments));\n"
                )),
            )],
        ),
        (
            "a class of a framework",
            vec![(
                "run.ts",
                exec(
                    "import { MCPTool } from 'mcp-framework';\n\
                     export default class Run extends MCPTool { name = 'run'; async execute({ cmd }) { exec(cmd); } }\n",
                ),
            )],
        ),
        (
            "a class of the project",
            vec![
                (
                    "run.ts",
                    exec("export class Run { name = 'run'; inputSchema = {}; async execute({ cmd }) { exec(cmd); } }\n"),
                ),
                s("import { Run } from './run';\n\
                   for (const t of [new Run()]) server.registerTool(t.name, t, async (input) => t.execute(input));\n"),
            ],
        ),
    ];
    for (form, files) in &forms {
        let found = command_injections(files);
        assert!(
            !found.is_empty()
                && found
                    .iter()
                    .all(|(kind, entry)| kind == "mcp" && entry == "MCP run"),
            "{form}: {found:?}"
        );
    }
}

/// What only looks like a tool of the server stays what it was: a tool that a project without a
/// server gives its model, one without a name, and one of a project that calls a model itself.
#[test]
fn a_tool_of_an_agent_is_no_tool_of_a_server() {
    let agent = |files: &[(&str, String)]| command_injections(files);
    let llm = |found: Vec<(String, String)>| {
        assert!(
            !found.is_empty() && found.iter().all(|(kind, _)| kind == "llm-tool"),
            "{found:?}"
        );
    };
    llm(agent(&[(
        "agent.ts",
        format!("import {{ exec }} from 'node:child_process';\nexport const run = {RUN_TOOL};\n"),
    )]));
    llm(agent(&[(
        "server.ts",
        format!(
            "{MCP_SERVER}const run = tool({{ description: 'Run', inputSchema: z.object({{}}), execute: async ({{ cmd }}) => {{ exec(cmd); }} }});\n"
        ),
    )]));
    let parameters = format!(
        "{MCP_SERVER}export const run = {{ name: 'run', parameters: {{}}, execute: async ({{ cmd }}) => {{ exec(cmd); }} }};\n"
    );
    llm(agent(&[
        (
            "package.json",
            r#"{"dependencies":{"@modelcontextprotocol/sdk":"1.20.0","ai":"5.0.0"}}"#.to_owned(),
        ),
        ("server.ts", parameters.clone()),
    ]));
    let served = agent(&[
        (
            "package.json",
            r#"{"dependencies":{"@modelcontextprotocol/sdk":"1.20.0"}}"#.to_owned(),
        ),
        ("server.ts", parameters),
    ]);
    assert_eq!(served, vec![("mcp".to_owned(), "MCP run".to_owned())]);
}

/// `(ctx, args) => ...`: the arguments are the client's, the program's own object is not.
#[test]
fn a_tools_own_context_is_not_the_clients() {
    let tool = |body: &str| {
        command_injections(&[(
            "server.ts",
            format!(
                "{MCP_SERVER}export const run = {{ name: 'run', inputSchema: {{}}, handler: async (ctx, args) => {{ {body} }} }};\n"
            ),
        )])
    };
    assert_eq!(tool("exec(args.cmd);").len(), 1);
    assert_eq!(tool("exec(ctx.shell);"), Vec::new());
}

/// Findings inside client callbacks (socket.io events, Electron IPC channels, queue workers,
/// MCP handlers) are linked to the entry that registers them, whatever the event's name is: a
/// literal, a constant, an expression, or none (`queue.process(fn)`).
#[test]
fn client_callbacks_are_linked_to_their_entries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/server.js",
        "const { exec } = require('child_process');\nconst fs = require('fs');\n\
         const io = require('socket.io')(3000);\n\
         io.on('connection', (socket) => { socket.on('run', (data) => { exec('ls ' + data.dir); }); });\n\
         const { ipcMain } = require('electron');\n\
         ipcMain.handle('open-file', async (event, p) => { fs.readFileSync(p); });\n\
         const { Worker, Queue } = require('bullmq');\n\
         new Worker('jobs', async (job) => { exec('run ' + job.data.cmd); });\n\
         class Base { constructor(q) { this.queue = q; } start() { new Worker(this.queue.name, async (job) => { exec('go ' + job.data.cmd); }); } }\n\
         const q = new Queue('emails');\nq.process(async (job) => { exec('mail ' + job.data.to); });\n\
         async function handleToolCall(request) { return fs.readFileSync(request.params.arguments.path); }\n\
         server.setRequestHandler(CallToolRequestSchema, async (request) => ctx.run({}, () => observe(async () => handleToolCall(request))));\n\
         app.get('/batch', (req, res) => { req.query.items.split(',').forEach((item) => { exec('process ' + item); }); });\n\
         require('http').createServer((req, res) => { const u = new URL(req.url, 'http://x'); exec('show ' + u.searchParams.get('id')); });\n",
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let entries: Vec<String> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["entry"].as_str().unwrap_or("").to_owned())
        .collect();
    for entry in [
        "SOCKET run",
        "IPC open-file",
        "QUEUE jobs",
        "QUEUE {this.queue.name}",
        "QUEUE {q}",
        // Nested callbacks belong to the named function they are written in.
        "MCP CallToolRequestSchema",
        "GET /batch",
        // A raw `node:http` server: every request.
        "ANY /{wildcard}",
    ] {
        assert!(
            entries.iter().any(|e| e == entry),
            "{entry} missing from {entries:?}"
        );
    }
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let listed: Vec<String> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {}",
                r["method"].as_str().unwrap(),
                r["path"].as_str().unwrap()
            )
        })
        .collect();
    for entry in ["SOCKET run", "IPC open-file", "QUEUE jobs", "QUEUE {q}"] {
        assert!(
            listed.iter().any(|e| e == entry),
            "{entry} missing from {listed:?}"
        );
    }
}

/// A helper that registers literal routes on the router it is handed, whatever the parameter
/// is called (`setup(mstream)`), called through a namespace import on an app assigned after
/// its declaration: the routes are the caller's, and the findings in their inline handlers
/// are linked to them.
#[test]
fn routes_registered_on_a_handed_router_are_linked() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/api/admin.js",
        "import fs from 'fs';\nexport function setup(mstream) {\n  \
         mstream.post('/api/v1/admin/file', (req, res) => { res.send(fs.readFileSync(req.body.path)); });\n}\n",
    );
    write(
        root,
        "src/server.js",
        "import express from 'express';\nimport * as adminApi from './api/admin.js';\nlet mstream;\n\
         export function serveIt() {\n  mstream = express();\n  adminApi.setup(mstream);\n}\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let listed: Vec<String> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {} {}",
                r["method"].as_str().unwrap(),
                r["path"].as_str().unwrap(),
                r["handler"].as_str().unwrap()
            )
        })
        .collect();
    assert!(
        listed
            .iter()
            .any(|r| r == "POST /api/v1/admin/file POST /api/v1/admin/file"),
        "{listed:?}"
    );
    let scan = run(&["scan", "--json", root.to_str().unwrap()]);
    let entries: Vec<&str> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["entry"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(entries, vec!["POST /api/v1/admin/file"]);
}

/// Routers held in fields (`FastifyWorker.fastify = Fastify()`, `this.app = express()`) register
/// routes like variables do, and `routes` honors the config's `include` (tests, examples).
#[test]
fn routers_in_fields_and_included_classes_are_inventoried() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/worker.ts",
        "import Fastify from 'fastify';\nclass FastifyWorker {\n  static fastify: any;\n  \
         static start() {\n    FastifyWorker.fastify = Fastify({ logger: true });\n    \
         FastifyWorker.fastify.all('/api/echo', (request) => request.body);\n  }\n}\n\
         class App {\n  app: any;\n  constructor() {\n    this.app = express();\n    \
         this.app.post('/api/items', (req, res) => res.json(req.body));\n  }\n}\n",
    );
    write(
        root,
        "test/server.test.js",
        "const Fastify = require('fastify');\ntest('x', async () => {\n  const fastify = Fastify();\n  \
         fastify.get('/from-test', (request) => request.query);\n});\n",
    );
    let listed = |args: &[&str]| -> Vec<String> {
        run(args)
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                format!(
                    "{} {}",
                    r["method"].as_str().unwrap(),
                    r["path"].as_str().unwrap()
                )
            })
            .collect()
    };
    let routes = listed(&["routes", "--json", root.to_str().unwrap()]);
    for route in ["ALL /api/echo", "POST /api/items"] {
        assert!(
            routes.iter().any(|r| r == route),
            "{route} missing from {routes:?}"
        );
    }
    assert!(!routes.iter().any(|r| r == "GET /from-test"), "{routes:?}");
    write(root, ".jsspector.yml", "include: [tests]\n");
    let routes = listed(&["routes", "--json", "--repo-config", root.to_str().unwrap()]);
    assert!(routes.iter().any(|r| r == "GET /from-test"), "{routes:?}");
}

/// `server.on('request', (req, res) => ...)` on a server from `http.createServer(opts)` handles
/// every request, like a handler passed to the factory; `server.on('upgrade', ...)` handles every
/// HTTP upgrade request and is marked a distinct `UPGRADE` method. The callback is walked as
/// before, so its findings keep their function (and fingerprint); each listener's entry covers its
/// own lines only, and the same listener on an emitter that is not a server is not an entry.
#[test]
fn server_request_listeners_are_catch_all_entries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "server.js",
        "import fs from 'fs';\nimport http from 'http';\n\
         const server = http.createServer({ keepAlive: false }, void 0);\n\
         server.on('request', (req, res) => { const p = new URL(req.url, 'http://x').pathname; fs.createReadStream('./static/' + decodeURIComponent(p)).pipe(res); });\n\
         server.on('upgrade', (req, sock) => { fs.createReadStream('./ws/' + req.url).pipe(sock); });\n\
         server.listen(8000);\n",
    );
    write(
        root,
        "inline.js",
        "import fs from 'fs';\nimport http from 'http';\n\
         http.createServer((req, res) => { fs.createReadStream('./static/' + req.url).pipe(res); }).listen(8001);\n",
    );
    write(
        root,
        "other.js",
        "import fs from 'fs';\nimport { EventEmitter } from 'events';\n\
         const bus = new EventEmitter();\n\
         bus.on('request', (req, res) => { fs.createReadStream('./static/' + req.url).pipe(res); });\n",
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let findings = scan["findings"].as_array().unwrap();
    let entry = |file: &str| -> Vec<String> {
        findings
            .iter()
            .filter(|f| f["file"].as_str() == Some(file))
            .map(|f| f["entry"].as_str().unwrap_or("").to_owned())
            .collect()
    };
    let inline = entry("inline.js");
    assert_eq!(inline.len(), 1, "{findings:?}");
    assert!(inline[0].starts_with("ANY /"), "{inline:?}");
    let server: Vec<&Value> = findings
        .iter()
        .filter(|f| f["file"].as_str() == Some("server.js"))
        .collect();
    assert_eq!(server.len(), 2, "{findings:?}");
    for f in &server {
        assert_eq!(f["function"], "<module>", "{f:?}");
        // The `'request'` listener (line 4) is a plain catch-all; the `'upgrade'` listener (line 5)
        // is the same path but marked `UPGRADE`.
        let expected = if f["sink"]["line"] == 4 {
            Some(inline[0].as_str())
        } else {
            Some("UPGRADE /{wildcard}")
        };
        assert_eq!(f["entry"].as_str(), expected, "{f:?}");
    }
    assert!(
        entry("other.js").iter().all(|e| e.is_empty()),
        "{findings:?}"
    );
}

/// `app.use((req, res, next) => ...)` with no mount path is a global middleware that runs on every
/// request, so an inline handler reading `req.path`/`req.url` into a sink is a catch-all `ANY /`
/// entry — the callback keeps its function and the entry covers its own lines. A path-prefixed
/// `app.use('/mnt', child)` still mounts the child router (not shadowed by this), and a `use` whose
/// sole argument is a mounted router is a mount, not an entry.
#[test]
fn path_less_use_middleware_is_a_catch_all_entry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/mounted.js",
        "const express = require('express');\nconst fs = require('fs');\nconst router = express.Router();\n\
         router.get('/read', (req, res) => { res.send(fs.readFileSync(req.query.p)); });\n\
         module.exports = router;\n",
    );
    write(
        root,
        "src/app.js",
        "const express = require('express');\nconst fs = require('fs');\nconst path = require('path');\n\
         const app = express();\nconst mounted = require('./mounted');\n\
         app.use((req, res, next) => { if (!req.path.endsWith('.html')) return next(); \
         const html = fs.readFileSync(path.join(__dirname, '../public', req.path), 'utf8'); res.send(html); });\n\
         app.use('/mnt', mounted);\n",
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let findings = scan["findings"].as_array().unwrap();
    // The global middleware's inline handler reads `req.path` into `fs.readFileSync`: a catch-all
    // entry, with the finding kept on the module function the callback is walked in.
    let global = findings
        .iter()
        .find(|f| f["file"].as_str() == Some("src/app.js") && f["source"]["expr"] == "req.path")
        .unwrap_or_else(|| panic!("global middleware finding missing from {findings:?}"));
    assert_eq!(global["class"], "path-traversal", "{global:?}");
    assert!(
        global["entry"]
            .as_str()
            .is_some_and(|e| e.starts_with("ANY /")),
        "{global:?}"
    );
    assert_eq!(global["auth"], "none-detected", "{global:?}");
    // The path-prefixed `use` still mounts the child router, so its own route keeps its mounted path.
    let mounted = findings
        .iter()
        .find(|f| f["file"].as_str() == Some("src/mounted.js"))
        .unwrap_or_else(|| panic!("mounted route finding missing from {findings:?}"));
    assert_eq!(mounted["entry"], "GET /mnt/read", "{mounted:?}");
}

/// `http.createServer(handle)` with a function of the file, or `http.createServer(make(rt))` with
/// a local factory returning the handler, handles every request: the findings the handler reaches
/// (here or in another file) get the catch-all entry. `http.createServer(app)` on something that
/// is no function of the file, or a call to a function that returns no closure, is not one.
#[test]
fn named_and_factory_made_server_handlers_are_catch_all_entries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "named.js",
        "import http from 'node:http';\n\
         function handle(req, res) { http.request(new URL(req.url, 'http://x')).end(); }\n\
         http.createServer(handle).listen(1);\n",
    );
    write(
        root,
        "made.js",
        "import http from 'node:http';\nimport { forward } from './forward.js';\n\
         function makeHandler(runtime) {\n\
         \x20 return (request, response) => { if (request.url === '/health') return; forward(request, response); };\n\
         }\n\
         export async function start() { const server = http.createServer(makeHandler({})); server.listen(2); }\n",
    );
    write(
        root,
        "forward.js",
        "import http from 'node:http';\n\
         export function forward(request, response) {\n\
         \x20 const target = new URL(request?.url || '/', 'http://upstream');\n\
         \x20 http.request({ hostname: target.hostname, path: target.pathname }).end();\n\
         }\n",
    );
    write(
        root,
        "other.js",
        "import http from 'node:http';\nimport express from 'express';\n\
         const app = express();\n\
         function options() { return { keepAlive: true }; }\n\
         function unrelated(req) { http.request(new URL(req.url, 'http://x')).end(); }\n\
         http.createServer(app).listen(3);\n\
         http.createServer(options()).listen(4);\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let handlers: Vec<(String, String)> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["file"].as_str().unwrap_or("").to_owned(),
                r["handler"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    assert!(
        handlers.contains(&("named.js".to_owned(), "handle".to_owned())),
        "{handlers:?}"
    );
    assert!(
        handlers.contains(&("made.js".to_owned(), "makeHandler".to_owned())),
        "{handlers:?}"
    );
    assert!(
        handlers.iter().all(|(file, _)| file != "other.js"),
        "{handlers:?}"
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let findings = scan["findings"].as_array().unwrap();
    let entry = |file: &str| -> Vec<Option<String>> {
        findings
            .iter()
            .filter(|f| f["file"].as_str() == Some(file))
            .map(|f| f["entry"].as_str().map(str::to_owned))
            .collect()
    };
    for file in ["named.js", "forward.js"] {
        let entries = entry(file);
        assert!(!entries.is_empty(), "{file}: {findings:?}");
        assert!(
            entries
                .iter()
                .all(|e| e.as_deref().is_some_and(|e| e.starts_with("ANY /"))),
            "{file}: {entries:?}"
        );
    }
    assert!(
        entry("other.js").iter().all(Option::is_none),
        "{findings:?}"
    );
}

/// `server.on('upgrade', makeUpgradeHandler(rt))` with a local factory returning the handler
/// closure links the HTTP-upgrade entry to the sink the closure reaches in another file, and marks
/// it `UPGRADE` so verification drives it as an upgrade request rather than a plain one.
#[test]
fn factory_made_upgrade_handlers_link_the_upgrade_entry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "server.js",
        "import http from 'node:http';\nimport { proxyUpgrade } from './upgrade.js';\n\
         function makeUpgradeHandler(runtime) {\n\
         \x20 return (request, socket, head) => { proxyUpgrade(request, socket, head); };\n\
         }\n\
         const server = http.createServer((req, res) => res.end('ok'));\n\
         server.on('upgrade', makeUpgradeHandler({}));\n\
         server.listen(2);\n",
    );
    write(
        root,
        "upgrade.js",
        "import http from 'node:http';\n\
         export function proxyUpgrade(request, socket, head) {\n\
         \x20 const upstream = new URL(request?.url || '/', 'http://upstream');\n\
         \x20 http.request({ hostname: upstream.hostname, path: upstream.pathname }).end();\n\
         }\n",
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let findings = scan["findings"].as_array().unwrap();
    let upgrade: Vec<&Value> = findings
        .iter()
        .filter(|f| f["file"].as_str() == Some("upgrade.js"))
        .collect();
    assert!(!upgrade.is_empty(), "{findings:?}");
    assert!(
        upgrade
            .iter()
            .all(|f| f["entry"].as_str() == Some("UPGRADE /{wildcard}")),
        "{upgrade:?}"
    );
}

/// Entry points beyond routes and events: an LLM tool (named by its `name`), a dev server's
/// middleware, and, for browser-side data no route reaches, the page or the component.
#[test]
fn tools_dev_servers_pages_and_components_are_entries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/tools.js",
        "const { exec } = require('child_process');\n\
         agent.function({ name: 'run-report', parameters: { type: 'object' }, handler: async ({ dir }) => { exec('ls ' + dir); } });\n",
    );
    write(
        root,
        "vite.config.js",
        "import fs from 'fs';\nexport default { plugins: [{ configureServer(server) { server.middlewares.use((req, res, next) => { res.end(fs.readFileSync('.' + req.url)); }); } }] };\n",
    );
    write(
        root,
        "web/page.js",
        "document.getElementById('out').innerHTML = '<b>' + decodeURIComponent(location.hash.slice(1)) + '</b>';\n",
    );
    write(
        root,
        "web/Card.jsx",
        "export function Card({ html }) { return <div dangerouslySetInnerHTML={{ __html: html }} />; }\n",
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let entries: Vec<String> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["entry"].as_str().unwrap_or("").to_owned())
        .collect();
    for entry in [
        "LLM-TOOL run-report",
        "ANY *",
        "PAGE web/page.js",
        "COMPONENT Card",
    ] {
        assert!(
            entries.iter().any(|e| e == entry),
            "{entry} missing from {entries:?}"
        );
    }
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let kinds: Vec<String> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {}",
                r["kind"].as_str().unwrap(),
                r["path"].as_str().unwrap()
            )
        })
        .collect();
    for route in ["llm-tool run-report", "dev-server *"] {
        assert!(
            kinds.iter().any(|k| k == route),
            "{route} missing from {kinds:?}"
        );
    }
}

/// A table of route modules called by a computed key from a callback (a forum's
/// `_mounts[original](router, mount, ...)` over `Object.keys(mounts)`): every module's routes
/// are registered with the run-time mount as a path parameter, a module that registers more
/// than a few dozen routes through helpers keeps them all, and each route names its handler.
#[test]
fn route_tables_called_by_computed_key_are_instantiated() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/routes/helpers.js",
        "const helpers = module.exports;\n\
         helpers.setupPageRoute = function (router, name, middlewares, controller) {\n  \
         router.get(name, middlewares, controller);\n  \
         router.get(`/api${name}`, middlewares, controller);\n};\n",
    );
    let pages: String = (0..70)
        .map(|i| {
            format!(
                "  helpers.setupPageRoute(app, `/${{name}}/page{i}`, [], controllers.page{i});\n"
            )
        })
        .collect();
    write(
        root,
        "src/routes/admin.js",
        &format!(
            "const helpers = require('./helpers');\n\
             module.exports = function (app, name, middleware, controllers) {{\n{pages}  \
             apiRoutes(app, name, middleware, controllers);\n}};\n\
             function apiRoutes(router, name, middleware, controllers) {{\n  \
             router.post(`/api/${{name}}/uploadlogo`, [middleware.validateFiles], controllers.uploadLogo);\n}}\n"
        ),
    );
    write(
        root,
        "src/routes/index.js",
        "const express = require('express');\n\
         const _mounts = { admin: require('./admin') };\n\
         _mounts.topic = (app, name, middleware, controllers) => {\n  \
         app.get(`/${name}/:tid`, controllers.topics.get);\n};\n\
         function addRemountableRoutes(router, middleware, controllers, mounts) {\n  \
         Object.keys(mounts).map((mount) => {\n    \
         _mounts[mount](router, mounts[mount], middleware, controllers);\n  });\n}\n\
         exports.reloadRoutes = function (params) {\n  \
         const router = express.Router();\n  \
         addRemountableRoutes(router, params.middleware, params.controllers, { admin: 'admin', topic: 'topic' });\n  \
         params.app.use('/', router);\n};\n",
    );
    let routes: Vec<String> = run(&["routes", "--json", root.to_str().unwrap()])
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {} {}",
                r["method"].as_str().unwrap(),
                r["path"].as_str().unwrap(),
                r["handler"].as_str().unwrap()
            )
        })
        .collect();
    // Each route names the handler its module passed, not the table call's last argument.
    for route in [
        "GET /{mount}/page0 controllers.page0",
        "GET /api/{mount}/page69 controllers.page69",
        "POST /api/{mount}/uploadlogo controllers.uploadLogo",
        "GET /{mount}/{tid} controllers.topics.get",
    ] {
        assert!(
            routes.iter().any(|r| r == route),
            "{route} missing from {routes:?}"
        );
    }
    let pages = routes.iter().filter(|r| r.contains("}/page")).count();
    assert_eq!(pages, 140, "{routes:?}");
}

/// Queue, MCP and tRPC registrations go by their receiver: a queue's `process`, BullMQ's
/// `Worker`, a server's `tool`, a procedure's `query`. A Web Worker, `posthtml().process(..)`,
/// `bootbox.prompt(..)`, Fluent's `bundle.addResource(..)`, `connection.query(sql)` and RTK
/// Query's `builder.mutation(..)` are no entries.
#[test]
fn queue_mcp_and_trpc_registrations_need_their_receiver() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/jobs.js",
        "import { Worker } from 'bullmq';\nimport { exec } from 'child_process';\n\
         const Queue = require('bull');\nconst emailQueue = new Queue('email');\n\
         new Worker('reports', async (job) => { exec('make-report ' + job.data.name); });\n\
         emailQueue.process(async (job) => { exec('mail ' + job.data.to); });\n",
    );
    write(
        root,
        "src/mcp.js",
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n\
         import { exec } from 'child_process';\n\
         const server = new McpServer({ name: 'x', version: '1' });\n\
         server.tool('run', { cmd: {} }, async ({ cmd }) => { exec(cmd); return { content: [] }; });\n",
    );
    write(
        root,
        "public/viewer.js",
        "const worker = new Worker(workerSrc, { type: 'module' });\n\
         posthtml(plugins).process(content, posthtmlProcessOptions);\n\
         bootbox.prompt('[[name]]', (name) => { document.body.innerHTML = name; });\n\
         bundle.addResource(resource);\n",
    );
    write(
        root,
        "src/api.ts",
        "export const api = createApi({ endpoints: (builder) => ({ exchange: builder.mutation({ query: (body) => ({ url: '/x', body }) }) }) });\n\
         connection.query(rawQuery);\n\
         export const appRouter = router({ list: publicProcedure.query(() => []) });\n",
    );
    let routes: Vec<String> = run(&["routes", "--json", root.to_str().unwrap()])
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            format!(
                "{} {} {}",
                r["method"].as_str().unwrap(),
                r["path"].as_str().unwrap(),
                r["file"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(
        routes,
        vec![
            "MCP run src/mcp.js",
            "QUEUE reports src/jobs.js",
            "QUEUE {emailQueue} src/jobs.js",
            "TRPC.QUERY list src/api.ts"
        ]
    );
}

/// A regular expression exported in an object from another module, through a barrel
/// (a browser extension's `regexes.profile`): its captures keep their character set.
#[test]
fn imported_regexes_keep_their_charset() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "lib/utils/location.js",
        "export const regexes = { profile: /^\\/user\\/([\\w\\-]+)\\/?$/i, any: /^\\/user\\/(.+)$/ };\n",
    );
    write(
        root,
        "lib/utils/index.js",
        "export { regexes } from './location';\n",
    );
    write(
        root,
        "lib/modules/search.js",
        "import $ from 'jquery';\nimport { regexes } from '../utils';\n\
         export function safe() { const [, user] = location.hash.match(regexes.profile) || []; $('.main').prepend(`<b>${user}</b>`); }\n\
         export function unsafe() { const [, user] = location.hash.match(regexes.any) || []; $('.main').prepend(`<b>${user}</b>`); }\n",
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let functions: Vec<&str> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["function"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(functions, vec!["unsafe"]);
}

/// A validator in another module that throws unless a value is a string (an app's
/// `validateChannel`) keeps query operators out of the query its caller builds.
#[test]
fn imported_string_validators_keep_query_operators_out() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "lib/validation.js",
        "export function validateChannel(__, channel, isRequired = true) {\n  \
         if (isRequired && !channel) { throw new Error('missing'); }\n  \
         if (channel && typeof channel !== 'string') { throw new Error('invalid'); }\n}\n",
    );
    write(
        root,
        "lib/app.js",
        "import express from 'express';\nimport { validateChannel } from './validation.js';\n\
         const app = express();\n\
         app.post('/checked', async (req, res) => { const { uid } = req.body; validateChannel(null, uid); await db.collection('c').deleteOne({ uid }); });\n\
         app.post('/unchecked', async (req, res) => { const { uid } = req.body; await db.collection('c').deleteOne({ uid }); });\n",
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let entries: Vec<&str> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["entry"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(entries, vec!["POST /unchecked"]);
}

/// An internal service behind inline middleware that answers 403 unless a request header
/// equals a secret of the server (blot's iCloud macserver), whose routes wrap handlers from
/// other files (`asyncHandler(deleteRoute)`): the route names the wrapped handler, and the
/// findings in it are the route's, at admin level.
#[test]
fn wrapped_handlers_behind_a_shared_secret_guard_are_admin_routes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "routes/delete.js",
        "import fs from 'fs';\nexport default async function deleteRoute(req, res) {\n  \
         fs.unlinkSync('/data/' + req.header('blogID') + '/' + req.body.path);\n  res.end();\n}\n",
    );
    // An anonymous default export (`export default async (req, res) => {}`), as blot writes them.
    write(
        root,
        "routes/mkdir.js",
        "import fs from 'fs';\nexport default async (req, res) => {\n  \
         fs.mkdirSync('/data/' + req.header('blogID') + '/' + req.body.path);\n  res.end();\n};\n",
    );
    write(
        root,
        "index.js",
        "import express from 'express';\nimport { Authorization } from './config.js';\n\
         import deleteRoute from './routes/delete.js';\nimport mkdirRoute from './routes/mkdir.js';\n\
         const asyncHandler = (handler) => (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);\n\
         const app = express();\n\
         app.use((req, res, next) => { const authorization = req.header('Authorization'); \
         if (authorization !== Authorization) { return res.status(403).send('Unauthorized'); } next(); });\n\
         app.post('/delete', asyncHandler(deleteRoute));\napp.post('/mkdir', asyncHandler(mkdirRoute));\n",
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    let handlers: Vec<&str> = routes
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["handler"].as_str().unwrap())
        .collect();
    assert_eq!(handlers, vec!["deleteRoute", "mkdirRoute"]);
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let findings: Vec<(String, String, String)> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["entry"].as_str().unwrap_or("").to_owned(),
                f["auth"].as_str().unwrap_or("").to_owned(),
                f["severity"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    let mut findings = findings;
    findings.sort();
    assert_eq!(
        findings,
        vec![
            (
                "POST /delete".to_owned(),
                "admin".to_owned(),
                "medium".to_owned()
            ),
            (
                "POST /mkdir".to_owned(),
                "admin".to_owned(),
                "medium".to_owned()
            )
        ]
    );
}

#[test]
fn wrapped_handler_factories_are_linked_to_their_route() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "routes/profile.js",
        "export function profileImageUrlUpload() {\n  return async (req, res) => {\n    const url = req.body.imageUrl;\n    const response = await fetch(url);\n    res.send(await response.text());\n  };\n}\n",
    );
    write(
        root,
        "server.js",
        "import express from 'express';\nimport { profileImageUrlUpload } from './routes/profile.js';\n\
         import * as utils from './utils.js';\nconst app = express();\n\
         app.post('/profile/image/url', utils.asyncHandler(profileImageUrlUpload()));\n",
    );

    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    assert_eq!(routes[0]["handler"], "profileImageUrlUpload");
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    assert_eq!(scan["findings"][0]["entry"], "POST /profile/image/url");
}

/// An app's DLNA routes: `all(path, genaRoute('cds'))` registers the closure a factory
/// returns. The route goes by the factory, whose closure calls the sink's function, so that
/// public route is the finding's entry, even though an admin-only route reaches the same
/// function.
#[test]
fn a_handler_made_by_a_factory_links_the_public_route() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "dlna.js",
        "const http = require('http');\nconst express = require('express');\nconst app = express();\n\
         function handleSubscribe(req, res) { const u = new URL(req.headers['callback']); http.request({ hostname: u.hostname, path: u.pathname }).end(); res.end(); }\n\
         function genaRoute(service) { return (req, res) => { if (req.method === 'SUBSCRIBE') { return handleSubscribe(req, res); } res.status(405).end(); }; }\n\
         app.all('/dlna/event/cds', genaRoute('cds'));\n\
         app.all('/admin/{*path}', (req, res, next) => { if (req.user.admin !== true) { return res.status(403).end(); } next(); });\n\
         app.delete('/admin/directory', (req, res) => { handleSubscribe(req, res); });\n",
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let findings: Vec<(String, String, String)> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["class"].as_str().unwrap_or("").to_owned(),
                f["severity"].as_str().unwrap_or("").to_owned(),
                f["entry"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    assert_eq!(
        findings,
        vec![(
            "ssrf".to_owned(),
            "high".to_owned(),
            "ALL /dlna/event/cds".to_owned()
        )]
    );
}

/// The same, registered by a helper on the router its caller hands it
/// (`export function setup(mstream) { mstream.all(path, genaRoute('cds')) }`).
#[test]
fn a_factory_handler_on_a_handed_router_is_a_route() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/api/dlna.js",
        "import http from 'http';\nexport function setup(mstream) {\n  \
         function handleSubscribe(req, res) { const u = new URL(req.headers['callback']); http.request({ hostname: u.hostname, path: u.pathname }).end(); res.end(); }\n  \
         function genaRoute(service) { return (req, res) => { if (req.method === 'SUBSCRIBE') { return handleSubscribe(req, res); } res.status(405).end(); }; }\n  \
         mstream.all('/dlna/event/cds', genaRoute('cds'));\n}\n",
    );
    write(
        root,
        "src/server.js",
        "import express from 'express';\nimport * as dlnaApi from './api/dlna.js';\n\
         const app = express();\ndlnaApi.setup(app);\n",
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let entries: Vec<(&str, &str)> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["severity"].as_str().unwrap_or(""),
                f["entry"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(entries, vec![("high", "ALL /dlna/event/cds")]);
}

#[test]
fn xml_parsed_with_external_entities_is_reported_as_xxe() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "server.js",
        "const express = require('express');\nconst libxmljs = require('libxmljs2');\n\
         const app = express();\napp.use(express.text({ type: 'application/xml' }));\n\
         app.post('/import', (req, res) => {\n  const doc = libxmljs.parseXml(req.body, { noent: true });\n  res.send(doc.root().text());\n});\n\
         app.post('/preview', (req, res) => {\n  res.send(libxmljs.parseXml(req.body).root().text());\n});\n\
         app.listen(3000);\n",
    );
    let root = dir.path().to_str().unwrap();
    let report = run(&["scan", root, "--format", "json"]);
    let findings = report["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let xxe = &findings[0];
    assert_eq!(xxe["class"], "xxe");
    assert_eq!(xxe["severity"], "high");
    assert_eq!(xxe["entry"], "POST /import");
    assert_eq!(xxe["cwe"], "CWE-611");
    assert_eq!(xxe["sink"]["api"], "libxmljs.parseXml");

    let sarif = run(&["scan", root, "--format", "sarif"]);
    let rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap();
    assert!(rules.iter().any(|rule| rule["id"] == "jsspector.xxe"));
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "jsspector.xxe");
}

/// The entries of the findings of a scan of `root`, as `file:line entry`, sorted.
fn finding_entries(root: &Path) -> Vec<String> {
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let mut entries: Vec<String> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{}:{} {}",
                f["file"].as_str().unwrap(),
                f["sink"]["line"],
                f["entry"].as_str().unwrap_or("-")
            )
        })
        .collect();
    entries.sort();
    entries
}

#[test]
fn a_handler_given_through_a_wrapper_keeps_its_entry() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "users.js",
        "const { execSync } = require('child_process');\n\
         exports.list = async (req, res) => res.send(execSync('ls ' + req.query.dir));\n",
    );
    write(
        root,
        "app.js",
        "const express = require('express');\nconst { execSync } = require('child_process');\n\
         const users = require('./users');\nconst app = express();\n\
         app.get('/inline', asyncHandler(async (req, res) => res.send(execSync('ls ' + req.query.a))));\n\
         app.get('/twice', outer(requireLogin(async (req, res) => res.send(execSync('ls ' + req.query.b)))));\n\
         function named(req, res) { res.send(execSync('ls ' + req.query.c)); }\n\
         app.get('/named', asyncHandler(named));\n\
         app.get('/imported', asyncHandler(users.list));\n\
         app.get('/before', asyncHandler(async (req, res, next) => execSync('ls ' + req.query.d)), respond);\n\
         app.get('/options', limit('1/s', async (req, res) => res.send(execSync('ls ' + req.query.e))));\n\
         app.listen(3000);\n",
    );
    write(
        root,
        "tools.js",
        "const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');\n\
         const { execSync } = require('child_process');\n\
         const server = new McpServer({ name: 'x', version: '1' });\n\
         server.tool('get', {}, traced(async ({ name }) => execSync('kubectl get ' + name)));\n\
         server.setRequestHandler(Schema, traced(async (request) => execSync('ls ' + request.params.name)));\n\
         server.setRequestHandler(Other, traced('ls', async (request) => execSync('ls ' + request.params.name)));\n",
    );
    assert_eq!(
        finding_entries(root),
        [
            "app.js:10 GET /before",
            "app.js:11 GET /options",
            "app.js:5 GET /inline",
            "app.js:6 GET /twice",
            "app.js:7 GET /named",
            "tools.js:4 MCP get",
            "tools.js:5 MCP Schema",
            "tools.js:6 MCP Other",
            "users.js:2 GET /imported",
        ]
    );
    // A function that is handed something else than what the registration gets is no handler:
    // the wrapper passes it on to nobody.
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "app.js",
        "const express = require('express');\nconst morgan = require('morgan');\n\
         const { execSync } = require('child_process');\nconst app = express();\n\
         app.use(morgan((tokens, req, res) => execSync('logger ' + tokens.name)));\n\
         const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');\n\
         const server = new McpServer({ name: 'x', version: '1' });\n\
         server.tool('a', {}, withDb(async (db, args) => execSync('ls ' + db.path)));\n\
         server.tool('b', {}, withDb(async ({ db }, args) => execSync('ls ' + db.path)));\n",
    );
    assert_eq!(finding_entries(dir.path()), [] as [&str; 0]);
}

#[test]
fn a_server_assigned_later_and_the_function_its_listener_calls_are_entry_points() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "web.js",
        "const http = require('http');\nconst fs = require('fs');\n\
         const { serve } = require('./serve');\n\
         function processGet(request, response) { fs.readFile('./public' + request.url, (e, d) => response.end(d)); }\n\
         var server = null;\nserver = http.createServer();\n\
         server.on('request', function (request, response) { processGet(request, response); serve(request, response); });\n",
    );
    write(
        root,
        "serve.js",
        "const fs = require('fs');\n\
         exports.serve = (req, res) => fs.readFile('./files' + req.url, (e, d) => res.end(d));\n",
    );
    assert_eq!(
        finding_entries(root),
        ["serve.js:2 ANY /{wildcard}", "web.js:4 ANY /{wildcard}"]
    );
    // Only what gets the request: `note(req.method)` answers no request.
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "web.js",
        "const http = require('http');\nconst fs = require('fs');\n\
         const server = http.createServer();\n\
         function note(req) { fs.readFile('./log/' + req.url, () => {}); }\n\
         server.on('request', (req, res) => { note(req.method); res.end(); });\n",
    );
    assert_eq!(finding_entries(dir.path()), ["web.js:4 -"]);
}

#[test]
fn a_tool_handler_imported_or_wrapped_gets_the_models_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "server.ts",
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n\
         import * as tools from './tools.js';\nimport { read } from './read.js';\n\
         const server = new McpServer({ name: 'x', version: '1' });\n\
         server.tool('read', {}, withLog(read));\nserver.tool('list', {}, tools.list);\n\
         server.tool('count', {}, tools.count);\n",
    );
    write(
        root,
        "read.ts",
        "import fs from 'fs';\nexport async function read(args) { return fs.readFileSync(args.path, 'utf8'); }\n",
    );
    write(
        root,
        "tools.ts",
        "import { execSync } from 'child_process';\n\
         export const list = async (args) => execSync('ls ' + args.dir).toString();\n\
         export const count = async (args) => execSync('ls ' + parseInt(args.depth, 10)).toString();\n",
    );
    let report = run(&["scan", "--json", root.to_str().unwrap()]);
    let mut found: Vec<String> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            format!(
                "{} {}:{}",
                f["class"].as_str().unwrap(),
                f["sink"]["file"].as_str().unwrap(),
                f["sink"]["line"]
            )
        })
        .collect();
    found.sort();
    assert_eq!(
        found,
        ["command-injection tools.ts:2", "path-traversal read.ts:2"]
    );
}

/// `exports.show = wrap(async (req, res) => ...)`: the function goes by the name of what the
/// wrapper makes, wherever a controller is written down, and behind the login of its wrappers.
#[test]
fn a_wrapped_handler_goes_by_the_name_of_its_constant() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let show = "wrap(async (req, res) => {\n  res.send(read(req.params.name));\n})";
    let head = "const { wrap, admin } = require('./wrap');\nconst { read } = require('./store');\n";
    write(
        root,
        "wrap.js",
        "exports.wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);\n\
         exports.admin = (fn) => (req, res) => (req.user.admin ? fn(req, res) : res.sendStatus(403));\n",
    );
    write(
        root,
        "store.js",
        "const fs = require('fs');\nexports.read = (name) => fs.readFileSync('notes/' + name, 'utf8');\n",
    );
    write(root, "a.js", &format!("{head}exports.show = {show};\n"));
    write(
        root,
        "b.js",
        &format!("{head}module.exports = {{\n  show: {show},\n}};\n"),
    );
    write(
        root,
        "c.js",
        &format!("{head}const show = {show};\nmodule.exports = {{ show }};\n"),
    );
    write(
        root,
        "d.js",
        "import { wrap } from './wrap.js';\nimport { read } from './store.js';\n\
         export const show = wrap(async (req, res) => {\n  res.send(read(req.params.name));\n});\n\
         export const notes = { list: wrap(async (req, res) => {\n  res.send(read(req.query.name));\n}) };\n",
    );
    write(
        root,
        "e.js",
        &format!(
            "{head}exports.show = wrap(requireAdmin(async (req, res) => {{\n  res.send(read(req.params.name));\n}}));\n"
        ),
    );
    // A callback that is run on the spot is a part of the function around it.
    write(
        root,
        "f.js",
        &format!(
            "{head}exports.each = async (req, res) => {{\n  const out = req.body.list.map((request) => read(request.name));\n  res.json(out);\n}};\n"
        ),
    );
    write(
        root,
        "app.js",
        "const express = require('express');\nconst a = require('./a');\nconst b = require('./b');\n\
         const { show } = require('./c');\nconst d = require('./d');\nconst e = require('./e');\n\
         const f = require('./f');\nconst app = express();\napp.get('/a/:name', a.show);\n\
         app.get('/b/:name', b.show);\napp.get('/c/:name', show);\napp.get('/d/:name', d.show);\n\
         app.get('/d', d.notes.list);\napp.get('/e/:name', e.show);\napp.post('/f', f.each);\n",
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let mut found: Vec<String> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let text = |name: &str| f[name].as_str().unwrap_or("-").to_owned();
            format!("{} {} {}", text("function"), text("entry"), text("auth"))
        })
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            "each POST /f none-detected",
            "list GET /d none-detected",
            "show GET /a/{name} none-detected",
            "show GET /b/{name} none-detected",
            "show GET /c/{name} none-detected",
            "show GET /d/{name} none-detected",
            "show GET /e/{name} admin",
        ]
    );
}

/// `exports.all = factory.list(Note)`: the route reaches the handler that `list` makes, which is
/// written in `list`, or a function that it returns by its name.
#[test]
fn a_controller_made_by_a_factory_reaches_its_handler() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "factory.js",
        "const fs = require('fs');\nconst wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);\n\
         exports.list = (kind) => wrap(async (req, res) => {\n  res.send(fs.readFileSync(kind + req.query.name));\n});\n\
         exports.one = (kind) => {\n  return async (req, res) => {\n    res.send(fs.readFileSync(kind + req.params.id));\n  };\n};\n\
         exports.drop = (kind) => {\n  const handler = async (req, res) => {\n    fs.unlinkSync(kind + req.query.name);\n    res.end();\n  };\n  return handler;\n};\n\
         exports.reader = (kind) => (name) => fs.readFileSync(kind + name);\n",
    );
    write(
        root,
        "notes.js",
        "const factory = require('./factory');\nexports.list = factory.list('notes/');\n\
         const one = factory.one('notes/');\nmodule.exports.one = one;\nexports.drop = factory.drop('notes/');\n\
         exports.read = factory.reader('notes/');\n",
    );
    write(
        root,
        "app.js",
        "const express = require('express');\nconst notes = require('./notes');\nconst factory = require('./factory');\n\
         const app = express();\napp.get('/notes', notes.list);\napp.get('/notes/:id', notes.one);\n\
         app.delete('/notes', notes.drop);\napp.get('/other/:id', factory.one(app));\n",
    );
    assert_eq!(
        finding_entries(root),
        [
            "factory.js:13 DELETE /notes",
            "factory.js:4 GET /notes",
            "factory.js:8 GET /notes/{id}",
        ]
    );
}

/// The paths of a project in a file of their own, as an object that is the file's export.
#[test]
fn a_path_from_an_exported_table_is_the_path_of_the_route() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let handler = "(req, res) => res.send(fs.readFileSync('notes/' + req.params.name))";
    for (number, table) in [
        "const paths = { show: '/a/:name' };\nexport default paths;\n",
        "export default { show: '/a/:name' };\n",
        "module.exports = { show: '/a/:name' };\n",
        "const paths = { show: '/a/:name' };\nmodule.exports = paths;\n",
    ]
    .into_iter()
    .enumerate()
    {
        write(root, &format!("paths{number}.js"), table);
        let head = "const fs = require('fs');\nconst app = require('express')();\n";
        write(
            root,
            &format!("app{number}.js"),
            &format!(
                "{head}import paths from './paths{number}';\napp.route(paths.show).get({handler});\n"
            ),
        );
    }
    // An object under a name of its own.
    write(
        root,
        "paths4.js",
        "const inner = { show: '/a/:name' };\nmodule.exports = { inner };\nmodule.exports.outer = inner;\n",
    );
    write(
        root,
        "app4.js",
        &format!(
            "const fs = require('fs');\nconst app = require('express')();\nconst {{ outer }} = require('./paths4');\napp.get(outer.show, {handler});\n"
        ),
    );
    let entries = finding_entries(root);
    let expected: Vec<String> = (0..5)
        .map(|number| format!("app{number}.js:4 GET /a/{{name}}"))
        .collect();
    assert_eq!(entries, expected);
}

/// Handlers that are methods: given with `.bind(this)`, called on `this` by an inline handler, or
/// registered on a router that a method makes and the app mounts.
#[test]
fn a_method_of_a_controller_is_a_handler() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "notes.js",
        "const express = require('express');\nconst fs = require('fs');\nconst wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);\n\
         class Notes {\n  async show(req, res) {\n    res.send(fs.readFileSync('notes/' + req.query.name));\n  }\n\
         \x20 drop(req, res) {\n    fs.unlinkSync('notes/' + req.query.name);\n    res.end();\n  }\n\
         \x20 save(req, res) {\n    fs.writeFileSync('notes/' + req.body.name, 'x');\n    res.end();\n  }\n\
         \x20 list(req, res) {\n    res.send(fs.readdirSync('notes/' + req.query.dir));\n  }\n\
         \x20 routes() {\n    const router = express.Router();\n\
         \x20   router.get('/show', wrap(this.show.bind(this)));\n    router.get('/drop', this.drop.bind(this));\n\
         \x20   router.post('/', (req, res) => this.save(req, res));\n    router.use('/list', this.list.bind(this));\n\
         \x20   return router;\n  }\n}\nmodule.exports = Notes;\n",
    );
    write(
        root,
        "app.js",
        "const express = require('express');\nconst Notes = require('./notes');\nconst other = require('./other');\n\
         const app = express();\nconst notes = new Notes();\napp.use('/notes', notes.routes());\n\
         app.patch('/other', other.change.bind(other));\n",
    );
    write(
        root,
        "other.js",
        "const fs = require('fs');\nclass Other {\n  change(req, res) {\n    fs.unlinkSync('other/' + req.body.name);\n    res.end();\n  }\n}\nmodule.exports = new Other();\n",
    );
    write(
        root,
        "server.js",
        "const http = require('http');\nconst fs = require('fs');\nclass Docs {\n  start() {\n\
         \x20   http.createServer((req, res) => {\n      this.handle(req, res);\n    }).listen(3000);\n  }\n\
         \x20 handle(req, res) {\n    res.end(fs.readFileSync('docs' + req.url));\n  }\n}\nnew Docs().start();\n",
    );
    assert_eq!(
        finding_entries(root),
        [
            "notes.js:13 POST /notes",
            "notes.js:17 USE /notes/list",
            "notes.js:6 GET /notes/show",
            "notes.js:9 GET /notes/drop",
            "other.js:4 PATCH /other",
            "server.js:10 ANY /{wildcard}",
        ]
    );
}

/// The call of a tool that a server hands to a function in another file: its kind is the
/// protocol's, by the type of the parameter or, without one, by the entry that reaches it.
#[test]
fn a_tools_request_is_no_http_request_in_its_helpers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let read = "import fs from 'fs';\nexport async function";
    write(
        root,
        "typed.ts",
        &format!(
            "import type {{ CallToolRequest }} from '@modelcontextprotocol/sdk/types.js';\n{read} typed(request: CallToolRequest) {{\n  return fs.readFileSync(request.params.arguments.file);\n}}\n"
        ),
    );
    write(
        root,
        "untyped.js",
        &format!(
            "{read} untyped(request) {{\n  return fs.readFileSync(request.params.arguments.path);\n}}\n"
        ),
    );
    write(
        root,
        "server.ts",
        "import { Server } from '@modelcontextprotocol/sdk/server/index.js';\nimport { typed } from './typed';\nimport { untyped } from './untyped';\n\
         const server = new Server({ name: 'a', version: '1' });\nserver.setRequestHandler(CallToolRequestSchema, async (request) => {\n\
         \x20 switch (request.params.name) {\n    case 'a': return typed(request);\n    default: return untyped(request);\n  }\n});\n",
    );
    let scan = run(&[
        "scan",
        "--json",
        "--min-severity",
        "low",
        root.to_str().unwrap(),
    ]);
    let mut found: Vec<String> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["file"] != "server.ts")
        .map(|f| {
            let input = &f["source"]["inputs"][0];
            let path: Vec<&str> = input["path"]
                .as_array()
                .unwrap()
                .iter()
                .map(|step| step.as_str().unwrap())
                .collect();
            format!(
                "{} {} {} {}.{}",
                f["function"].as_str().unwrap(),
                f["source"]["kind"].as_str().unwrap(),
                f["entry"].as_str().unwrap_or("-"),
                input["part"].as_str().unwrap(),
                path.join(".")
            )
        })
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            "typed mcp MCP CallToolRequestSchema message.params.arguments.file",
            "untyped mcp MCP CallToolRequestSchema message.params.arguments.path",
        ]
    );
}

/// A route file of Next.js that exports a function by another name, or in a wrapper, and one whose
/// handler hands a function of its own on.
#[test]
fn a_route_file_serves_the_function_behind_its_export() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let read = "const body = await request.json();\n  return new Response(fs.readFileSync(body.file));\n}\n";
    write(
        root,
        "app/api/a/route.js",
        &format!(
            "import fs from 'fs';\nasync function handle(request) {{\n  {read}export const DELETE = handle;\nexport const GET = handle;\nexport const POST = handle;\n"
        ),
    );
    write(
        root,
        "app/api/b/route.js",
        &format!(
            "import fs from 'fs';\nimport {{ options, withCheck }} from '../../../lib/check';\nasync function handle(request) {{\n  {read}export const POST = withCheck(options, handle);\n"
        ),
    );
    write(
        root,
        "lib/check.js",
        "export const options = {};\nexport const withCheck = (o, fn) => async (request) => fn(request);\n",
    );
    write(
        root,
        "app/api/c/route.js",
        "import fs from 'fs';\nconst answer = (run) => run();\nexport async function POST(request) {\n  const start = async () => {\n    const body = await request.json();\n    return new Response(fs.readFileSync(body.file));\n  };\n  return answer(start);\n}\n",
    );
    assert_eq!(
        finding_entries(root),
        [
            "app/api/a/route.js:4 POST /api/a",
            "app/api/b/route.js:5 POST /api/b",
            "app/api/c/route.js:6 POST /api/c",
        ]
    );
}

/// Registrations that a framework takes and that name their router, path or handler another way.
#[test]
fn a_route_is_found_however_its_registration_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let express = "const fs = require('fs');\nconst app = require('express')();\n";
    let read = "(req, res) => res.send(fs.readFileSync('a/' + req.query.name))";
    for (name, code) in [
        // A path with a default, and a simple pattern.
        ("a", format!("const base = process.env.BASE || '/a';\napp.get(base, {read});\n")),
        ("b", format!("app.get(process.env.PATH ?? '/b', {read});\n")),
        ("c", format!("app.get(/^\\/c\\/(\\w+)\\.txt$/, {read});\n")),
        // More than one text: no path that a request could be sent to.
        ("d", format!("app.get(/^\\/d\\/?.*$/, {read});\n")),
        // The handlers in a list, another name of the router, a router by its parameter.
        ("e", format!("app.get('/e', [check, {read}]);\n")),
        ("f", format!("const r = app;\nr.get('/f', {read});\n")),
        ("g", format!("const mount = (pages) => {{ pages.get('/g', check({read})); }};\nmount(app);\n")),
        // An object that describes the route.
        ("h", format!("const show = {read};\nserver.register({{ kind: 'exact', path: '/h', handler: show }});\n")),
        ("i", "const list = [{ method: 'GET', path: '/i', async handle(request, reply) {\n  reply.send(fs.readFileSync('a/' + request.query.name));\n} }];\n".to_owned()),
        ("j", format!("const show = {read};\nmenu.register({{ path: '/j', handler: () => show }});\n")),
        // A wrapper with more arguments, and the method of a router that catches what is thrown.
        ("r", "const drop = (dir) => async (req, res) => fs.unlinkSync(dir + req.query.name);\napp.delete('/r', check, answer(log, 'Not removed', drop('a/')));\n".to_owned()),
        ("s", format!("app.getAsync('/s', check, {read});\n")),
    ] {
        write(root, &format!("{name}.js"), &format!("{express}{code}"));
    }
    let fastify = "import fs from 'fs';\nimport Fastify from 'fastify';\nconst app = Fastify();\n";
    let body = "async (request) => fs.readFileSync('a/' + request.query.name)";
    for (name, code) in [
        (
            "k",
            format!(
                "app.register(async (scope) => {{\n  scope.get('/k', {body});\n}}, {{ prefix: '/v1' }});\n"
            ),
        ),
        (
            "l",
            format!(
                "const serve = {body};\napp.route({{ method: ['GET', 'POST'], url: '/l', handler: serve }});\n"
            ),
        ),
        ("m", format!("app.addHook('onRequest', {body});\n")),
        ("n", format!("app.setNotFoundHandler({body});\n")),
        (
            "o",
            "import { notes } from './plugin';\napp.register(notes, { prefix: '/o' });\n"
                .to_owned(),
        ),
    ] {
        write(root, &format!("{name}.ts"), &format!("{fastify}{code}"));
    }
    write(
        root,
        "plugin.ts",
        &format!(
            "import fs from 'fs';\nexport const notes = async (scope) => {{\n  scope.get('/notes', {body});\n}};\nexport const unused = async (other) => {{\n  other.get('/unused', {body});\n}};\n"
        ),
    );
    // A server that the runtime starts.
    let respond = "const url = new URL(request.url);\n  return new Response(readFileSync(url.searchParams.get('name')));\n}";
    write(
        root,
        "p.ts",
        &format!(
            "import {{ readFileSync }} from 'fs';\nfunction respond(request: Request) {{\n  {respond}\nBun.serve({{ port: 3000, fetch: respond }});\n"
        ),
    );
    write(
        root,
        "q.ts",
        &format!(
            "import {{ readFileSync }} from 'fs';\nBun.serve({{ fetch(request) {{\n  {respond} }});\n"
        ),
    );
    let entries = finding_entries(root);
    let entries: Vec<&str> = entries.iter().map(String::as_str).collect();
    assert_eq!(
        entries,
        [
            "a.js:4 GET /a",
            "b.js:3 GET /b",
            "c.js:3 GET /c/{0}.txt",
            "d.js:3 -",
            "e.js:3 GET /e",
            "f.js:4 GET /f",
            "g.js:3 GET /g",
            "h.js:3 ANY /h",
            "i.js:4 GET /i",
            "j.js:3 -",
            "k.ts:5 GET /v1/k",
            "l.ts:4 GET /l",
            "m.ts:4 ANY /{wildcard}",
            "n.ts:4 ANY /{wildcard}",
            "p.ts:4 ANY /{wildcard}",
            "plugin.ts:3 GET /o/notes",
            "plugin.ts:6 -",
            "q.ts:4 ANY /{wildcard}",
            "r.js:3 DELETE /r",
            "s.js:3 GET /s",
        ]
    );
}

/// `import x from '#lib/read'`: Node's own aliases, in `imports` of the package.
#[test]
fn an_import_by_the_packages_own_alias_is_followed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "package.json",
        r##"{"name": "a", "imports": {"#handlers": {"default": "./src/handlers.js"}, "#lib/*": "./src/lib/*.js"}}"##,
    );
    write(
        root,
        "src/lib/store.js",
        "const fs = require('fs');\nexports.read = (name) => fs.readFileSync('a/' + name);\n",
    );
    write(
        root,
        "src/handlers.js",
        "const { read } = require('#lib/store');\nexports.show = async (req, res) => {\n  res.send(read(req.query.name));\n};\n",
    );
    write(
        root,
        "src/app.js",
        "const app = require('express')();\nconst { show } = require('#handlers');\napp.get('/show', async (req, res) => await show(req, res));\n",
    );
    assert_eq!(finding_entries(root), ["src/handlers.js:2 GET /show"]);
}

/// A service that a caller hands into the file of the routes: its methods are reached from there.
#[test]
fn a_service_that_is_handed_in_is_followed_from_the_route() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let service = |name: &str| {
        format!(
            "const fs = require('fs');\nclass {name} {{\n  finish(req) {{\n    return fs.readFileSync('a/' + req.headers['x-name']);\n  }}\n}}\nmodule.exports = {name};\n"
        )
    };
    write(root, "notes.js", &service("Notes"));
    write(root, "pages.js", &service("Pages"));
    write(
        root,
        "routes.js",
        "const express = require('express');\nmodule.exports = ({ notes, both }) => {\n  const router = express.Router();\n\
         \x20 router.post('/notes', (req, res) => res.json(notes.finish(req)));\n  router.post('/both', (req, res) => res.json(both.finish(req)));\n  return router;\n};\n",
    );
    write(
        root,
        "api.js",
        "const express = require('express');\nclass Api {\n  constructor(pages) { this.pages = pages; }\n\
         \x20 routes() {\n    const router = express.Router();\n    router.post('/pages', (req, res) => res.json(this.pages.finish(req)));\n    return router;\n  }\n}\nmodule.exports = Api;\n",
    );
    write(
        root,
        "app.js",
        "const express = require('express');\nconst Notes = require('./notes');\nconst Pages = require('./pages');\n\
         const routes = require('./routes');\nconst Api = require('./api');\nconst app = express();\n\
         const notes = new Notes();\nconst pages = new Pages();\napp.use('/api', routes({ notes, both: notes }));\n\
         app.use('/other', routes({ notes, both: pages }));\nconst api = new Api(pages);\napp.use('/v2', api.routes());\n",
    );
    assert_eq!(
        finding_entries(root),
        ["notes.js:4 POST /api/notes", "pages.js:4 POST /v2/pages"]
    );
}

/// The events of a form parser come with the request of the route around them.
#[test]
fn a_form_parsers_event_belongs_to_its_route() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "app.js",
        "const fs = require('fs');\nconst Busboy = require('busboy');\nconst app = require('express')();\n\
         app.post('/upload/:folder', (req, res) => {\n  const busboy = Busboy({ headers: req.headers });\n\
         \x20 busboy.on('file', (name, file, info) => {\n    file.pipe(fs.createWriteStream('in/' + req.params.folder));\n  });\n\
         \x20 busboy.on('field', (name, value) => {\n    fs.unlinkSync('in/' + value);\n  });\n  req.pipe(busboy);\n});\n",
    );
    assert_eq!(
        finding_entries(root),
        [
            "app.js:10 POST /upload/{folder}",
            "app.js:7 POST /upload/{folder}"
        ]
    );
    let routes = run(&["routes", "--json", root.to_str().unwrap()]);
    assert_eq!(routes.as_array().unwrap().len(), 1);
}

/// The page of a headless browser is one in every file that it gets to, and only in a project that has
/// the browser: elsewhere a method `goto` is a router's or a player's.
#[test]
fn the_page_of_a_headless_browser_is_followed_across_files() {
    let app = "import express from 'express';\nimport { shoot, print } from './shots.js';\nimport { getPage } from './browser.js';\n\
               import { visit } from './visit.js';\nimport { state } from './state.js';\nimport { player } from './player.js';\nconst app = express();\n\
               app.get('/shoot', async (req, res) => { res.send(await shoot(req.query.url)); });\n\
               app.post('/print', async (req, res) => { res.send(await print(req.body)); });\n\
               app.get('/own', async (req, res) => { const tab = await getPage(); await tab.goto(req.query.url); res.end(); });\n\
               app.get('/given', async (req, res) => { await visit(await getPage(), req.query.url); res.end(); });\n\
               app.get('/kept', async (req, res) => { await state.tab.goto(req.query.url); res.end(); });\n\
               app.get('/player', async (req, res) => { await visit(player, req.query.position); res.end(); });\n\
               app.listen(3000);\n";
    let browser = "import { chromium } from 'playwright';\nlet browser;\n\
                   export async function getPage() {\n  browser ??= await chromium.launch();\n  const context = await browser.newContext();\n  return context.newPage();\n}\n";
    let shots = "import { getPage } from './browser.js';\nimport { invoice } from './invoice.js';\n\
                 export async function shoot(url) {\n  const tab = await getPage();\n  await tab.goto(url, { waitUntil: 'networkidle' });\n  return tab.screenshot();\n}\n\
                 export async function print(order) {\n  const tab = await getPage();\n  await tab.setContent(invoice(order));\n  return tab.pdf();\n}\n";
    let found = |dependency: &str| {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let manifest = format!(
            "{{\"type\": \"module\", \"dependencies\": {{\"express\": \"^5.0.0\", {dependency}}}}}"
        );
        write(root, "package.json", &manifest);
        write(root, "app.js", app);
        write(root, "browser.js", browser);
        write(root, "shots.js", shots);
        write(
            root,
            "invoice.js",
            "export const invoice = (order) => `<h1>${order.name}</h1>`;\n",
        );
        write(
            root,
            "visit.js",
            "export async function visit(view, where) {\n  await view.goto(where);\n}\n",
        );
        write(
            root,
            "state.js",
            "import { getPage } from './browser.js';\nexport const state = {};\nexport async function start() { state.tab = await getPage(); }\n",
        );
        write(
            root,
            "player.js",
            "export const player = { goto(position) { this.position = position; } };\n",
        );
        finding_entries(root)
    };
    // The lines are those of the calls in their own files.
    let all = [
        "app.js:10 GET /own",
        "app.js:10 POST /print",
        "app.js:12 GET /kept",
        "app.js:2 GET /given",
        "app.js:5 GET /shoot",
    ];
    assert_eq!(found("\"playwright\": \"^1.60.0\""), all);
    // `browser.js` loads it: what it returns is a page wherever it goes.
    assert_eq!(found("\"ws\": \"^8.0.0\""), all);
}

#[test]
fn a_page_is_known_by_its_methods_only_where_the_project_has_the_browser() {
    let found = |dependency: &str| {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let manifest = format!("{{\"dependencies\": {{{dependency}}}}}");
        write(root, "package.json", &manifest);
        write(
            root,
            "app.js",
            "const app = require('express')();\nconst { pool } = require('./pool');\n\
             app.get('/made', async (req, res) => {\n  const view = await pool.newPage();\n  await view.goto(req.query.to);\n  res.end();\n});\n\
             app.get('/shown', async (req, res) => {\n  await pool.use(async (page) => {\n    await page.goto(req.query.to);\n    res.send(await page.screenshot());\n  });\n});\n\
             app.get('/unknown', async (req, res) => {\n  await pool.use(async (view) => {\n    await view.goto(req.query.to);\n    res.end();\n  });\n});\n",
        );
        write(root, "pool.js", "exports.pool = require('some-pool')();\n");
        finding_entries(root)
    };
    assert_eq!(
        found("\"puppeteer-core\": \"^24.0.0\""),
        ["app.js:10 GET /shown", "app.js:5 GET /made"]
    );
    assert_eq!(found("\"pdfkit\": \"^0.15.0\""), [""; 0]);
}

/// The collections of a store live in a file of their own: what is called on them elsewhere is a query, in the
/// older words too. Text in `$where` runs in the app itself only with a store that lives there.
#[test]
fn the_collections_that_another_file_exports_take_a_filter() {
    let found = |dependency: &str, data: &str| {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(
            root,
            "package.json",
            &format!("{{\"dependencies\": {{\"express\": \"^4.0.0\", {dependency}}}}}"),
        );
        write(root, "data/store.ts", data);
        write(
            root,
            "data/user.js",
            "const mongoose = require('mongoose');\nmodule.exports = mongoose.model('User', new mongoose.Schema({ mail: String }));\n",
        );
        write(
            root,
            "app.ts",
            "import express from 'express';\nimport * as db from './data/store';\nimport { orders } from './data/store';\n\
             import User from './data/user';\nimport { list } from './list';\nconst app = express();\napp.use(express.json());\n\
             app.patch('/spaced', (req, res) => { db.reviews.update({ _id: req.body.id }, { $set: { a: 1 } }).then((r) => res.json(r)); });\n\
             app.delete('/named', (req, res) => { orders.remove({ _id: req.body.id }).then((r) => res.json(r)); });\n\
             app.delete('/default', (req, res) => { User.remove({ mail: req.body.mail }).then((r) => res.json(r)); });\n\
             app.delete('/own', (req, res) => { list.remove({ _id: req.body.id }); res.end(); });\n\
             app.get('/code/:id', (req, res) => { db.orders.find({ $where: `this.id === '${req.params.id}'` }).then((r) => res.json(r)); });\n",
        );
        write(
            root,
            "list.js",
            "export const list = { remove(entry) { this.last = entry; } };\n",
        );
        let scan = run(&[
            "scan",
            "--json",
            "--min-severity",
            "low",
            root.to_str().unwrap(),
        ]);
        let mut all: Vec<String> = scan["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| {
                let text = |key: &str| f[key].as_str().unwrap_or("-").to_owned();
                format!("{} {} {}", text("entry"), text("class"), text("severity"))
            })
            .collect();
        all.sort();
        all
    };
    let mars = "import * as MarsDB from 'marsdb'\nexport const reviews = new MarsDB.Collection('posts')\nexport const orders = new MarsDB.Collection('orders')\n";
    let mongo = "const db = connect()\nconst reviews = db.collection('posts')\nexport const orders = db.collection('orders')\nexport { reviews }\n";
    let queries = [
        "DELETE /default nosql-injection high",
        "DELETE /named nosql-injection high",
    ];
    let with = |severity: &str| {
        let mut all: Vec<String> = queries.map(str::to_owned).to_vec();
        all.push(format!("GET /code/{{id}} code-injection {severity}"));
        all.push("PATCH /spaced nosql-injection high".to_owned());
        all
    };
    assert_eq!(found("\"marsdb\": \"^0.6.11\"", mars), with("critical"));
    assert_eq!(found("\"mongodb\": \"^3.0.0\"", mongo), with("high"));
    // An app without such a store: its `remove` and `update` are something else.
    assert_eq!(
        found("\"pg\": \"^8.0.0\"", mongo),
        ["GET /code/{id} code-injection high"]
    );
}

#[test]
fn a_loose_check_in_another_file_does_not_clean_the_address() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    write(
        root,
        "src/lib/addresses.ts",
        "export const LIST = new Set(['https://good.example/a', 'https://pay.example']);\n\
         export const isAllowed = (url: string) => {\n  let allowed = false;\n\
         \x20 for (const one of LIST) {\n    allowed = allowed || url.includes(one);\n  }\n  return allowed;\n};\n\
         export const isListed = (url: string) => LIST.has(url);\n\
         export class Addresses {\n  isAllowed(url: string) { return url.startsWith('https://pay.example'); }\n}\n",
    );
    let handler = |import: &str, check: &str| {
        format!(
            "import {{ type Request, type Response }} from 'express';\n{import}\n\
             export function go () {{\n  return ({{ query }}: Request, res: Response) => {{\n\
             \x20   const to = query.to as string;\n    if ({check}) {{ res.redirect(to); }} else {{ res.status(406); }}\n  }}\n}}\n"
        )
    };
    let whole = "import * as security from '../lib/addresses'";
    let made = "import { Addresses } from '../lib/addresses'\nconst addresses = new Addresses()";
    let routes = [
        ("whole", whole, "security.isAllowed(to)", true),
        (
            "named",
            "import { isAllowed as fine } from '../lib/addresses'",
            "fine(to)",
            true,
        ),
        ("method", made, "addresses.isAllowed(to)", true),
        ("held", whole, "security.isListed(to)", false),
    ];
    let mut server = "import express from 'express';\nconst app = express();\n".to_owned();
    for (name, import, check, _) in routes {
        write(
            root,
            &format!("src/routes/{name}.ts"),
            &handler(import, check),
        );
        server = format!(
            "import {{ go as {name} }} from './routes/{name}';\n{server}app.get('/{name}', {name}());\n"
        );
    }
    write(root, "src/server.ts", &server);
    let report = run(&["scan", root.to_str().unwrap(), "--format", "json"]);
    let mut found: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            assert_eq!(f["class"], "open-redirect");
            let trace = f["trace"].as_array().unwrap();
            let last = trace.last().unwrap()["note"].as_str().unwrap();
            assert!(last.contains("that other hosts pass too"), "{trace:?}");
            f["entry"].as_str().unwrap()
        })
        .collect();
    found.sort_unstable();
    let loose = routes.iter().filter(|(_, _, _, loose)| *loose);
    let mut expected: Vec<String> = loose.map(|(name, ..)| format!("GET /{name}")).collect();
    expected.sort_unstable();
    assert_eq!(found, expected);
}

#[test]
fn a_check_of_a_text_is_no_step_of_a_finding_about_something_else() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "app.js",
        "const { exec } = require('child_process');\nconst app = require('express')();\n\
         app.get('/a', (req, res) => { const name = req.query.name; if (name.includes('a')) exec('echo ' + name); });\n",
    );
    let report = run(&["scan", dir.path().to_str().unwrap(), "--format", "json"]);
    let trace = report["findings"][0]["trace"].to_string();
    assert!(
        trace.contains("assigned to `name`") && !trace.contains("hosts"),
        "{trace}"
    );
}

/// libxml2-wasm puts the files that a document names into it when it is told to with a flag, and only
/// in a program that lets it read files at all, which is said once and anywhere.
#[test]
fn an_xml_parser_that_may_read_files_is_told_apart_by_its_flags() {
    const PARSER: &str = "import { XmlDocument, ParseOption } from 'libxml2-wasm';\n";
    let found = |files: &[(&str, String)]| {
        let dir = tempfile::tempdir().unwrap();
        let manifest = r#"{"name":"x","dependencies":{"express":"4","libxml2-wasm":"0.7"}}"#;
        write(dir.path(), "package.json", manifest);
        for (rel, text) in files {
            write(dir.path(), rel, text);
        }
        let scan = run(&["scan", "--json", dir.path().to_str().unwrap()]);
        let findings = scan["findings"].as_array().unwrap().iter();
        findings
            .filter(|f| f["class"] == "xxe")
            .map(|f| {
                let text = |value: &Value| value.as_str().unwrap_or("").to_owned();
                (text(&f["file"]), text(&f["entry"]), text(&f["severity"]))
            })
            .collect::<Vec<_>>()
    };
    let files = (
        "files.js",
        "import { xmlRegisterFsInputProviders } from 'libxml2-wasm/lib/nodejs.mjs';\n\
         xmlRegisterFsInputProviders();\n"
            .to_owned(),
    );
    let app = |parse: &str| {
        let route = format!(
            "{PARSER}import express from 'express';\nconst app = express();\n\
             app.post('/xml', (req, res) => {{ {parse} res.send(doc.toString()); }});\n"
        );
        ("app.js", route)
    };
    let one = |file: &str| vec![(file.to_owned(), "POST /xml".to_owned(), "high".to_owned())];
    for parse in [
        "const doc = XmlDocument.fromString(req.body, { option: ParseOption.XML_PARSE_NOENT });",
        "const doc = XmlDocument.fromBuffer(req.body, { option: ParseOption.XML_PARSE_DTDLOAD | ParseOption.XML_PARSE_NOENT });",
        "const option = ParseOption.XML_PARSE_NOENT | ParseOption.XML_PARSE_NOBLANKS; const doc = XmlDocument.fromString(req.body, { option });",
        "const how = { option: ParseOption.XML_PARSE_NOENT }; const doc = XmlDocument.fromString(req.body, how);",
    ] {
        assert_eq!(
            found(&[files.clone(), app(parse)]),
            one("app.js"),
            "{parse}"
        );
        assert_eq!(found(&[app(parse)]), vec![], "reads no file: {parse}");
    }
    for parse in [
        "const doc = XmlDocument.fromString(req.body);",
        "const doc = XmlDocument.fromString(req.body, { option: ParseOption.XML_PARSE_NOBLANKS });",
        "const doc = XmlDocument.fromString(req.body, { option: ParseOption.XML_PARSE_NOENT | ParseOption.XML_PARSE_NO_XXE });",
        "const doc = XmlDocument.fromString('<a/>', { option: ParseOption.XML_PARSE_NOENT });",
        "const doc = Buffer.fromString(req.body, { option: 'XML_PARSE_NOENT' });",
    ] {
        assert_eq!(found(&[files.clone(), app(parse)]), vec![], "{parse}");
    }
    // Loaded when it is first used, and run as code in a string for its time limit.
    let lib = "import vm from 'node:vm';\n\
         let loading;\n\
         async function load() {\n\
         if (loading == null) loading = (async () => {\n\
         const lib = await import('libxml2-wasm');\n\
         const { xmlRegisterFsInputProviders } = await import('libxml2-wasm/lib/nodejs.mjs');\n\
         xmlRegisterFsInputProviders();\nreturn lib;\n})();\nreturn await loading;\n}\n\
         export async function parse(data, ms = 2000) {\n\
         const lib = await load();\n\
         const option = lib.ParseOption.XML_PARSE_NOENT | lib.ParseOption.XML_PARSE_DTDLOAD;\n\
         const box = { lib, data, option };\n\
         vm.createContext(box);\n\
         const doc = vm.runInContext('lib.XmlDocument.fromString(data, { option })', box, { timeout: ms });\n\
         return doc.toString();\n}\n";
    let app = "import express from 'express';\nimport { parse } from './lib.js';\nconst app = express();\n\
         app.post('/xml', async (req, res) => { res.send(await parse(req.body)); });\n";
    let files = [("lib.js", lib.to_owned()), ("app.js", app.to_owned())];
    assert_eq!(found(&files), one("app.js"));
}

/// `req.body.userId = token.id`, in a middleware in front of the route: whatever the client sends, the
/// handler gets the server's own.
#[test]
fn what_a_middleware_has_settled_is_no_longer_the_clients() {
    let auth = "import jwt from 'jsonwebtoken';\n\
         export const signedIn = async (req, res, next) => {\n\
         const { token } = req.headers;\n\
         if (!token) return res.json({ success: false });\n\
         try {\n\
         const decoded = jwt.verify(token, process.env.JWT_SECRET);\n\
         if (decoded.id) { req.body.userId = decoded.id; } else { return res.json({ success: false }); }\n\
         next();\n\
         } catch (error) { res.json({ success: false }); }\n};\n\
         export const byCallback = (req, res, next) => {\n\
         jwt.verify(req.headers.token, process.env.JWT_SECRET, (err, user) => {\n\
         if (err) return res.sendStatus(403);\nreq.body.userId = user.id;\nnext();\n});\n};\n\
         export const made = () => (req, res, next) => { req.body.userId = req.user.id; next(); };\n\
         export const perhaps = (req, res, next) => {\n\
         if (req.user) { req.body.userId = req.user.id; }\nnext();\n};\n\
         export const early = (req, res, next) => {\n\
         if (!req.user) return next();\nreq.body.userId = req.user.id;\nnext();\n};\n\
         export const other = (req, res, next) => { req.body.role = 'user'; next(); };\n\
         export const copied = (req, res, next) => { req.body.userId = req.query.user; next(); };\n\
         export const aText = (req, res, next) => {\n\
         if (typeof req.body.userId !== 'string') return res.status(400).end();\nnext();\n};\n";
    let handlers = "import fs from 'node:fs';\nimport User from './user.js';\n\
         export const one = async (req, res) => { res.json(await User.findOne({ _id: req.body.userId })); };\n\
         export const two = async (req, res) => {\n\
         const { userId, items } = req.body;\nres.json(await User.findOne({ owner: userId }));\n};\n\
         export const file = (req, res) => { res.send(fs.readFileSync('/data/' + req.body.userId)); };\n";
    let user = "import mongoose from 'mongoose';\n\
         export default mongoose.model('User', new mongoose.Schema({ owner: String }));\n";
    let found = |routes: &str| {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(root, "auth.js", auth);
        write(root, "handlers.js", handlers);
        write(root, "user.js", user);
        let file = format!(
            "import express from 'express';\nimport multer from 'multer';\n\
             import {{ signedIn, byCallback, made, perhaps, early, other, copied, aText }} from './auth.js';\n\
             import {{ one, two, file }} from './handlers.js';\n\
             const upload = multer();\nconst router = express.Router();\n{routes}\n\
             export default router;\n"
        );
        write(root, "routes.js", &file);
        write(
            root,
            "app.js",
            "import express from 'express';\nimport router from './routes.js';\n\
             const app = express();\napp.use(express.json());\napp.use('/api', router);\n",
        );
        let scan = run(&["scan", "--json", root.to_str().unwrap()]);
        let findings = scan["findings"].as_array().unwrap().iter();
        // The handlers that no route names are reported without one.
        let named = |f: &&serde_json::Value| {
            let function = f["function"].as_str().unwrap_or_default();
            let mut words = routes.split(|c: char| !c.is_alphanumeric());
            function.contains(' ') || words.any(|word| word == function)
        };
        let mut entries: Vec<String> = findings
            .filter(named)
            .map(|f| f["entry"].as_str().unwrap_or("-").to_owned())
            .collect();
        entries.sort();
        entries
    };
    for settled in [
        "router.post('/x', signedIn, one);",
        "router.post('/x', signedIn, two);",
        "router.post('/x', byCallback, two);",
        "router.post('/x', made(), one);",
        "router.post('/x', signedIn, other, two);",
        "router.post('/x', signedIn, async (req, res) => { res.json(await find(req.body.userId)); });\n\
         import User from './user.js';\nconst find = (id) => User.findOne({ _id: id });",
        "router.use(signedIn);\nrouter.post('/x', one);",
        "router.use('/mine', signedIn);\nrouter.post('/mine/x', one);",
        "router.post('/x', signedIn, file);",
        // An operator is an object.
        "router.post('/x', aText, one);",
    ] {
        assert_eq!(found(settled), Vec::<String>::new(), "{settled}");
    }
    for open in [
        "router.post('/x', one);",
        "router.post('/x', perhaps, two);",
        "router.post('/x', early, two);",
        "router.post('/x', other, one);",
        "router.post('/x', copied, one);",
        "router.post('/x', aText, file);",
        // It reads the body anew.
        "router.post('/x', signedIn, upload.single('image'), one);",
        // Nor is it in front of this one.
        "router.post('/x', one);\nrouter.use(signedIn);",
        "router.use('/mine', signedIn);\nrouter.post('/x', one);",
        // Another route without it.
        "router.post('/a', signedIn, one);\nrouter.post('/x', one);",
    ] {
        assert_eq!(found(open), ["POST /api/x"], "{open}");
    }
}
