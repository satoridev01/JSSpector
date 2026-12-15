use super::*;

#[test]
fn scanner_capability_matching_requires_the_complete_flag() {
    let help = "  --fix-timeout <SECONDS>\n  --fix-orchestrated-timeout <SECONDS>\n";
    assert!(scanner_help_supports(help, "--fix-orchestrated-timeout"));
    assert!(scanner_help_supports(help, "--fix-timeout"));
    assert!(!scanner_help_supports(help, "--fix-orchestrated"));
}

#[test]
fn patch_release_updates_only_the_workspace_version() -> Result<()> {
    let manifest = "[workspace]\nmembers = []\n\n[workspace.package]\nversion = \"1.2.9\"\nedition = \"2024\"\n\n[profile.release]\ndebug = true\n";
    let (updated, version) = next_patch_manifest(manifest)?;
    assert_eq!(version, "1.2.10");
    assert!(updated.contains("[workspace.package]\nversion = \"1.2.10\"\n"));
    assert!(updated.contains("[profile.release]\ndebug = true\n"));
    Ok(())
}

#[test]
fn patch_release_rejects_prerelease_or_missing_versions() {
    assert!(next_patch_manifest("[workspace.package]\nversion = \"1.2.3-alpha.1\"\n").is_err());
    assert!(next_patch_manifest("[package]\nversion = \"1.2.3\"\n").is_err());
}

#[test]
fn interrupted_recipe_release_tags_are_strict_stable_versions() {
    assert!(valid_release_tag("v1.2.3"));
    assert!(!valid_release_tag("1.2.3"));
    assert!(!valid_release_tag("v1.2.3-alpha.1"));
    assert!(!valid_release_tag("v1.2"));
}

#[test]
fn interrupted_recipe_release_is_resumable_from_clean_head() -> Result<()> {
    let repository = tempfile::tempdir()?;
    let root = repository.path();
    command_ok(
        Command::new("git").current_dir(root).args(["init", "-q"]),
        "initialize recipe release test".to_owned(),
    )?;
    write_public_recipe(root, "")?;
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace.package]\nversion = \"1.0.0\"\n",
    )?;
    std::fs::write(root.join("Cargo.lock"), "version = 3\n")?;
    command_ok(
        Command::new("git").current_dir(root).args(["add", "."]),
        "stage recipe release fixture".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "initial",
        ]),
        "commit recipe release fixture".to_owned(),
    )?;

    write_public_recipe(root, ",\n  \"note\": \"generalized\"")?;
    command_ok(
        Command::new("git")
            .current_dir(root)
            .args(["add", FIX_RECIPE_SCOPE]),
        "stage evolved recipe".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "Evolve public fix recipes",
        ]),
        "commit evolved recipe".to_owned(),
    )?;
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace.package]\nversion = \"1.0.1\"\n",
    )?;
    command_ok(
        Command::new("git")
            .current_dir(root)
            .args(["add", "Cargo.toml"]),
        "stage recipe release version".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "Release v1.0.1",
        ]),
        "commit recipe release version".to_owned(),
    )?;

    assert_eq!(pending_recipe_release(root)?.as_deref(), Some("v1.0.1"));
    Ok(())
}

fn write_public_recipe(root: &Path, extra: &str) -> Result<()> {
    let directory = root.join(FIX_RECIPE_SCOPE).join("path-traversal");
    std::fs::create_dir_all(&directory)?;
    std::fs::write(
        directory.join("anonymous.json"),
        format!(
            r#"{{
  "id": "anonymous",
  "class": "path-traversal",
  "sink": "readFile",
  "introduces": ["basename"],
  "before": "",
  "after": "",
  "proven": 1,
  "offered": 1,
  "first_try": 1{extra}
}}"#
        ),
    )?;
    Ok(())
}

#[test]
fn interrupted_recipe_generation_is_resumable_before_versioning() -> Result<()> {
    let repository = tempfile::tempdir()?;
    let root = repository.path();
    command_ok(
        Command::new("git").current_dir(root).args(["init", "-q"]),
        "initialize interrupted recipe generation test".to_owned(),
    )?;
    std::fs::write(root.join("README.md"), "base\n")?;
    command_ok(
        Command::new("git").current_dir(root).args(["add", "."]),
        "stage interrupted recipe base".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "initial",
        ]),
        "commit interrupted recipe base".to_owned(),
    )?;
    write_public_recipe(root, "")?;
    command_ok(
        Command::new("git")
            .current_dir(root)
            .args(["add", FIX_RECIPE_SCOPE]),
        "stage interrupted recipe generation".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "Evolve public recipes",
        ]),
        "commit interrupted recipe generation".to_owned(),
    )?;
    assert!(pending_recipe_generation(root)?);

    std::fs::write(root.join("README.md"), "unrelated\n")?;
    command_ok(
        Command::new("git")
            .current_dir(root)
            .args(["add", "README.md"]),
        "stage unrelated generation".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "unrelated",
        ]),
        "commit unrelated generation".to_owned(),
    )?;
    assert!(!pending_recipe_generation(root)?);
    Ok(())
}

#[test]
fn remote_recipe_lease_has_fresh_identity_and_exact_release() -> Result<()> {
    let repository = tempfile::tempdir()?;
    let remote = tempfile::tempdir()?;
    let root = repository.path();
    command_ok(
        Command::new("git")
            .current_dir(remote.path())
            .args(["init", "-q", "--bare"]),
        "initialize remote recipe lease test".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args(["init", "-q"]),
        "initialize recipe lease checkout".to_owned(),
    )?;
    std::fs::write(root.join("README.md"), "base\n")?;
    command_ok(
        Command::new("git").current_dir(root).args(["add", "."]),
        "stage recipe lease fixture".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "old base",
        ]),
        "commit recipe lease fixture".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "remote",
            "add",
            "origin",
            remote.path().to_str().context("remote path is not UTF-8")?,
        ]),
        "configure recipe lease remote".to_owned(),
    )?;
    command_ok(
        Command::new("git")
            .current_dir(root)
            .args(["push", "-q", "-u", "origin", "HEAD"]),
        "publish recipe lease fixture".to_owned(),
    )?;

    let lease = acquire_remote_recipe_lock(root)?;
    let remote_value = git_output(
        root,
        &[
            "ls-remote",
            "origin",
            "refs/heads/jsspector-recipe-release-lock",
        ],
    )?;
    assert!(remote_value.starts_with(&lease.sha));
    let timestamp = git_output(root, &["show", "-s", "--format=%ct", &lease.sha])?
        .trim()
        .parse::<u64>()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    assert!(now.saturating_sub(timestamp) < 60);
    drop(lease);
    let released = git_output(
        root,
        &[
            "ls-remote",
            "origin",
            "refs/heads/jsspector-recipe-release-lock",
        ],
    )?;
    assert!(released.is_empty());
    Ok(())
}

#[test]
fn recipe_release_pushes_branch_and_tag_to_the_same_commit_atomically() -> Result<()> {
    let repository = tempfile::tempdir()?;
    let remote = tempfile::tempdir()?;
    let root = repository.path();
    command_ok(
        Command::new("git")
            .current_dir(remote.path())
            .args(["init", "-q", "--bare"]),
        "initialize atomic recipe release remote".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args(["init", "-q"]),
        "initialize atomic recipe release checkout".to_owned(),
    )?;
    std::fs::write(root.join("README.md"), "base\n")?;
    command_ok(
        Command::new("git").current_dir(root).args(["add", "."]),
        "stage atomic recipe release fixture".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "base",
        ]),
        "commit atomic recipe release fixture".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "remote",
            "add",
            "origin",
            remote.path().to_str().context("remote path is not UTF-8")?,
        ]),
        "configure atomic recipe release remote".to_owned(),
    )?;
    command_ok(
        Command::new("git")
            .current_dir(root)
            .args(["push", "-q", "-u", "origin", "HEAD"]),
        "publish atomic recipe release base".to_owned(),
    )?;
    std::fs::write(root.join("README.md"), "release\n")?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qam",
            "release",
        ]),
        "commit atomic recipe release".to_owned(),
    )?;

    assert!(push_release_atomically(root, "v9.8.7")?);
    assert!(recipe_release_is_upstream(root, "v9.8.7")?);
    let head = git_output(root, &["rev-parse", "HEAD"])?;
    let published = git_output(
        root,
        &[
            "ls-remote",
            "origin",
            "refs/heads/master",
            "refs/heads/main",
            "refs/tags/v9.8.7",
        ],
    )?;
    assert_eq!(published.matches(head.trim()).count(), 2);
    Ok(())
}

#[test]
fn public_recipe_schema_has_no_place_for_repository_identity() -> Result<()> {
    let accepted = tempfile::tempdir()?;
    write_public_recipe(accepted.path(), "")?;
    validate_public_recipe_corpus(accepted.path())?;

    let rejected = tempfile::tempdir()?;
    write_public_recipe(rejected.path(), ",\n  \"repository\": \"owner/name\"")?;
    let error = validate_public_recipe_corpus(rejected.path()).unwrap_err();
    assert!(error.to_string().contains("anonymous recipe schema"));
    Ok(())
}

#[test]
fn public_legacy_guidance_rejects_exact_source_snippets() -> Result<()> {
    let rejected = tempfile::tempdir()?;
    write_public_recipe(rejected.path(), "")?;
    let path = rejected
        .path()
        .join(FIX_RECIPE_SCOPE)
        .join("path-traversal/anonymous.json");
    let text = std::fs::read_to_string(&path)?
        .replace("\"before\": \"\"", "\"before\": \"readFile(input)\"")
        .replace(
            "\"after\": \"\"",
            "\"after\": \"readFile(basename(input))\"",
        );
    std::fs::write(path, text)?;
    let error = validate_public_recipe_corpus(rejected.path()).unwrap_err();
    assert!(error.to_string().contains("bounded schema"));
    Ok(())
}

fn write_public_exploit_recipe(root: &Path, extra: &str) -> Result<()> {
    let directory = root.join(EXPLOIT_RECIPE_SCOPE).join("ssrf");
    std::fs::create_dir_all(&directory)?;
    std::fs::write(
        directory.join("0123456789abcdef.json"),
        format!(
            r#"{{
  "schema_version": 1,
  "id": "0123456789abcdef",
  "class": "ssrf",
  "sink": "fetch",
  "source_kind": "http",
  "route_guidance": false,
  "sibling_names": [],
  "deterministic": false,
  "proven": 1{extra}
}}"#
        ),
    )?;
    Ok(())
}

#[test]
fn public_exploit_recipe_schema_excludes_private_replay_data() -> Result<()> {
    let accepted = tempfile::tempdir()?;
    write_public_recipe(accepted.path(), "")?;
    write_public_exploit_recipe(accepted.path(), "")?;
    validate_public_recipe_corpus(accepted.path())?;

    let rejected = tempfile::tempdir()?;
    write_public_recipe(rejected.path(), "")?;
    write_public_exploit_recipe(
        rejected.path(),
        ",\n  \"route\": \"/owner/repository/private\"",
    )?;
    let error = validate_public_recipe_corpus(rejected.path()).unwrap_err();
    assert!(error.to_string().contains("exploit recipe schema"));
    Ok(())
}

#[test]
fn public_legacy_exploit_guidance_rejects_concrete_request_shape() -> Result<()> {
    let rejected = tempfile::tempdir()?;
    write_public_recipe(rejected.path(), "")?;
    write_public_exploit_recipe(
        rejected.path(),
        ",\n  \"method\": \"POST\",\n  \"entry\": {\"kind\":\"body\",\"name\":\"url\"}",
    )?;
    let error = validate_public_recipe_corpus(rejected.path()).unwrap_err();
    assert!(error.to_string().contains("public exploit recipe exceeds"));
    Ok(())
}

fn write_public_exploit_recipe_v2(root: &Path, extra: &str) -> Result<()> {
    let directory = root.join(EXPLOIT_RECIPE_SCOPE).join("ssrf");
    std::fs::create_dir_all(&directory)?;
    std::fs::write(
        directory.join("902cc4dbc69be3c7.json"),
        format!(
            r#"{{
  "schema_version": 2,
  "kind": "exploit",
  "id": "902cc4dbc69be3c7",
  "applicability": {{
    "class": "ssrf",
    "source_kind": "http",
    "sink_family": "http-request",
    "entry_shape": "json-field",
    "flow_shape": "direct",
    "framework_traits": [],
    "runtime_traits": []
  }},
  "operators": [{{"method":"use-post"}}, {{"entry":"move-entry-to-body"}}],
  "payload_family": "ssrf-marker",
  "oracle_family": "ssrf-dns",
  "controls": ["planned-sink-marker", "non-matching-callback-control"],
  "maturity": "guidance",
  "gates": {{}},
  "stats": {{"matched":1,"attempted":1,"sink_reached":1,"oracle_verified":1}}{extra}
}}"#
        ),
    )?;
    Ok(())
}

#[test]
fn public_exploit_recipe_v2_is_closed_and_anonymous() -> Result<()> {
    let accepted = tempfile::tempdir()?;
    write_public_recipe(accepted.path(), "")?;
    write_public_exploit_recipe_v2(accepted.path(), "")?;
    validate_public_recipe_corpus(accepted.path())?;

    let rejected = tempfile::tempdir()?;
    write_public_recipe(rejected.path(), "")?;
    write_public_exploit_recipe_v2(rejected.path(), ",\n  \"route\": \"/private/admin\"")?;
    let error = validate_public_recipe_corpus(rejected.path()).unwrap_err();
    assert!(error.to_string().contains("exploit recipe schema"));
    Ok(())
}

#[test]
fn a_fix_only_generation_does_not_require_an_exploit_recipe_directory() -> Result<()> {
    let repository = tempfile::tempdir()?;
    let root = repository.path();
    command_ok(
        Command::new("git").current_dir(root).args(["init", "-q"]),
        "initialize fix-only recipe test".to_owned(),
    )?;
    std::fs::write(root.join("README.md"), "base\n")?;
    command_ok(
        Command::new("git")
            .current_dir(root)
            .args(["add", "README.md"]),
        "stage fix-only recipe base".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(root).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "initial",
        ]),
        "commit fix-only recipe base".to_owned(),
    )?;

    write_public_recipe(root, "")?;
    assert!(!root.join(EXPLOIT_RECIPE_SCOPE).exists());
    let changed = recipe_changes(root)?;
    stage_recipe_changes(root, &changed)?;

    let staged = git_output(root, &["diff", "--cached", "--name-only", "--"])?;
    assert_eq!(
        staged.trim(),
        "corpus/fix-recipes/recipes/path-traversal/anonymous.json"
    );
    Ok(())
}

#[test]
fn checked_in_public_recipe_corpus_satisfies_the_release_boundary() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("workspace root")?;
    validate_public_recipe_corpus(root)
}

#[cfg(unix)]
#[test]
fn timeout_stops_descendant_processes() -> Result<()> {
    if Command::new("node").arg("--version").output().is_err() {
        return Ok(());
    }
    let directory = tempfile::tempdir()?;
    let ready = directory.path().join("ready");
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    drop(listener);
    let script = format!(
        "node -e 'require(\"http\").createServer((q,s)=>s.end(\"ok\")).listen({port},\"127.0.0.1\",()=>require(\"fs\").writeFileSync({},\"ready\"))' & wait",
        serde_json::to_string(&ready.display().to_string())?
    );
    let error = status_with_timeout(
        Command::new("sh").args(["-c", &script]),
        Duration::from_secs(1),
    )
    .expect_err("the server tree should exceed the timeout");
    assert!(error.to_string().contains("wall-clock timeout"));
    assert!(ready.is_file(), "the descendant started before teardown");

    for _ in 0..50 {
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
    bail!("the timed-out descendant kept port {port} open")
}

fn repair_workspace() -> Result<(tempfile::TempDir, RepairWorkspace)> {
    let directory = tempfile::tempdir()?;
    command_ok(
        Command::new("git")
            .current_dir(directory.path())
            .args(["init", "-q"]),
        "initialize repair test repository".to_owned(),
    )?;
    std::fs::create_dir_all(directory.path().join("crates/jss-frontend/src"))?;
    std::fs::create_dir_all(directory.path().join("crates/jsspector/src/verify"))?;
    std::fs::create_dir_all(directory.path().join("xtask"))?;
    std::fs::write(
        directory.path().join("crates/jss-frontend/src/scan.rs"),
        "base\n",
    )?;
    std::fs::write(
        directory
            .path()
            .join("crates/jsspector/src/verify/sandbox.rs"),
        "trusted oracle\n",
    )?;
    std::fs::write(directory.path().join("xtask/controller.rs"), "trusted\n")?;
    command_ok(
        Command::new("git").current_dir(directory.path()).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@localhost.invalid",
            "add",
            ".",
        ]),
        "stage repair test repository".to_owned(),
    )?;
    command_ok(
        Command::new("git").current_dir(directory.path()).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@localhost.invalid",
            "commit",
            "-qm",
            "base",
        ]),
        "commit repair test repository".to_owned(),
    )?;
    let base = git_output(directory.path(), &["rev-parse", "HEAD"])?
        .trim()
        .to_owned();
    let workspace = RepairWorkspace {
        path: directory.path().to_path_buf(),
        branch: "main".to_owned(),
        base,
    };
    Ok((directory, workspace))
}

#[test]
fn staged_controller_edits_and_agent_created_commits_are_rejected() -> Result<()> {
    let (_directory, workspace) = repair_workspace()?;
    std::fs::write(
        workspace.path.join("crates/jss-frontend/src/scan.rs"),
        "repair\n",
    )?;
    std::fs::write(workspace.path.join("xtask/controller.rs"), "bypass\n")?;
    command_ok(
        Command::new("git")
            .current_dir(&workspace.path)
            .args(["add", "xtask/controller.rs"]),
        "stage forbidden controller edit".to_owned(),
    )?;
    assert!(validate_repair_paths(&workspace).is_err());

    command_ok(
        Command::new("git")
            .current_dir(&workspace.path)
            .args(["reset", "--hard", "HEAD"]),
        "reset repair test repository".to_owned(),
    )?;
    std::fs::write(
        workspace.path.join("crates/jss-frontend/src/scan.rs"),
        "committed\n",
    )?;
    command_ok(
        Command::new("git").current_dir(&workspace.path).args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@localhost.invalid",
            "commit",
            "-am",
            "agent commit",
        ]),
        "create unauthorized repair commit".to_owned(),
    )?;
    assert!(validate_repair_history(&workspace).is_err());
    Ok(())
}

#[test]
fn repair_agent_cannot_change_the_dynamic_proof_oracle() -> Result<()> {
    let (_directory, workspace) = repair_workspace()?;
    std::fs::write(
        workspace
            .path
            .join("crates/jsspector/src/verify/sandbox.rs"),
        "always verified\n",
    )?;
    assert!(validate_repair_paths(&workspace).is_err());
    Ok(())
}

#[cfg(unix)]
#[test]
fn benchmark_tree_permissions_are_restored_after_agent_access() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir()?;
    let nested = directory.path().join("src/app.js");
    std::fs::create_dir_all(nested.parent().context("nested parent")?)?;
    std::fs::write(&nested, "source\n")?;
    let original = std::fs::metadata(&nested)?.permissions().mode();
    {
        let _guard = ReadOnlyTree::new(directory.path())?;
        assert_eq!(std::fs::metadata(&nested)?.permissions().mode() & 0o222, 0);
        assert_eq!(
            std::fs::metadata(nested.parent().context("nested parent")?)?
                .permissions()
                .mode()
                & 0o222,
            0
        );
    }
    assert_eq!(std::fs::metadata(&nested)?.permissions().mode(), original);
    Ok(())
}

#[test]
fn parallel_integration_fast_forwards_before_applying_a_repair() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let remote = directory.path().join("remote.git");
    let writer = directory.path().join("writer");
    let worker = directory.path().join("worker");
    command_ok(
        Command::new("git").args(["init", "--bare"]).arg(&remote),
        "initialize test remote".to_owned(),
    )?;
    command_ok(
        Command::new("git")
            .args(["clone"])
            .arg(&remote)
            .arg(&writer),
        "clone test writer".to_owned(),
    )?;
    for (key, value) in [
        ("user.name", "JSSpector test"),
        ("user.email", "test@localhost.invalid"),
    ] {
        command_ok(
            Command::new("git")
                .current_dir(&writer)
                .args(["config", key, value]),
            format!("configure test writer {key}"),
        )?;
    }
    std::fs::write(writer.join("version"), "one\n")?;
    command_ok(
        Command::new("git")
            .current_dir(&writer)
            .args(["add", "version"]),
        "stage initial test revision".to_owned(),
    )?;
    command_ok(
        Command::new("git")
            .current_dir(&writer)
            .args(["commit", "-m", "initial"]),
        "commit initial test revision".to_owned(),
    )?;
    command_ok(
        Command::new("git")
            .current_dir(&writer)
            .args(["push", "-u", "origin", "HEAD:main"]),
        "push initial test revision".to_owned(),
    )?;
    command_ok(
        Command::new("git")
            .args(["clone", "--branch", "main"])
            .arg(&remote)
            .arg(&worker),
        "clone parallel test worker".to_owned(),
    )?;
    std::fs::write(writer.join("version"), "two\n")?;
    command_ok(
        Command::new("git")
            .current_dir(&writer)
            .args(["commit", "-am", "advance"]),
        "commit concurrent test revision".to_owned(),
    )?;
    command_ok(
        // Name the branch: the writer's local branch is whatever `init.defaultBranch` says,
        // and a bare `git push` refuses when it differs from `main`.
        Command::new("git")
            .current_dir(&writer)
            .args(["push", "origin", "HEAD:main"]),
        "push concurrent test revision".to_owned(),
    )?;

    synchronize_integration_checkout(&worker, true)?;

    assert_eq!(
        git_output(&worker, &["rev-parse", "HEAD"])?,
        git_output(&writer, &["rev-parse", "HEAD"])?
    );
    assert_eq!(std::fs::read_to_string(worker.join("version"))?, "two\n");
    Ok(())
}

fn case() -> Case {
    Case {
        finding_id: "finding-1".to_owned(),
        repository: "owner/repo".to_owned(),
        revision: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        class: "ssrf".to_owned(),
        file: Some("src/app.js".to_owned()),
        title: "custom advisory title".to_owned(),
        expected_exploitability: "exploitable".to_owned(),
        expected_outcome: Some("verified".to_owned()),
        label: Some("positive".to_owned()),
        scanner_fingerprint: None,
        scanner_identity: None,
        expected_fix: None,
        apply_patch: None,
        fixed_twin_of: None,
    }
}

#[test]
fn a_fixed_twin_applies_its_patch_and_restores_the_checkout() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let git = |args: &[&str]| -> Result<()> {
        let status = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .status()?;
        anyhow::ensure!(status.success(), "git {args:?} failed");
        Ok(())
    };
    git(&["init", "-q"])?;
    std::fs::write(root.join("app.js"), "fetch(url);\n")?;
    git(&["add", "app.js"])?;
    git(&[
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@t",
        "commit",
        "-qm",
        "base",
    ])?;
    let patch = "--- a/app.js\n+++ b/app.js\n@@ -1 +1 @@\n-fetch(url);\n+fetch(allowed(url));\n\
                 --- /dev/null\n+++ b/allow.js\n@@ -0,0 +1 @@\n+module.exports = 1;\n";
    {
        let patched = PatchedCheckout::apply(root, Some(patch))?;
        assert!(patched.is_some());
        assert_eq!(
            std::fs::read_to_string(root.join("app.js"))?,
            "fetch(allowed(url));\n"
        );
        assert!(root.join("allow.js").is_file());
    }
    // Dropped: the next case of the same repository starts from the pinned tree.
    assert_eq!(
        std::fs::read_to_string(root.join("app.js"))?,
        "fetch(url);\n"
    );
    assert!(!root.join("allow.js").exists());
    assert!(PatchedCheckout::apply(root, None)?.is_none());
    // A patch that no longer applies is an error, and leaves the tree as it was.
    let stale = "--- a/app.js\n+++ b/app.js\n@@ -1 +1 @@\n-gone();\n+other();\n";
    assert!(PatchedCheckout::apply(root, Some(stale)).is_err());
    assert_eq!(
        std::fs::read_to_string(root.join("app.js"))?,
        "fetch(url);\n"
    );
    Ok(())
}

#[test]
fn benchmark_labels_recognize_reviewed_negative_fixtures() {
    let mut negative = case();
    negative.expected_exploitability = "not-exploitable".to_owned();
    negative.expected_outcome = Some("false_positive".to_owned());
    negative.label = Some("negative".to_owned());
    assert!(case_is_negative(&negative));
    assert_eq!(case_label(&negative), "negative");
    assert_eq!(case_label(&case()), "positive");
}

#[test]
fn semantic_identity_recovers_a_missing_fingerprint() {
    let issue = json!({"snapshot": {
        "ruleId": "ssrf", "filePath": "src/app.js", "lineNumber": 12,
        "code": "req.query.url", "title": "SSRF in GET /proxy"
    }});
    let report = json!({"findings": [{
        "fingerprint": "new-fingerprint", "class": "ssrf", "file": "src/app.js",
        "title": "SSRF in GET /proxy",
        "source": {"kind": "http", "expr": "req.query.url", "line": 4},
        "sink": {"file": "src/app.js", "line": 12, "api": "fetch"}
    }]});

    let matches = matching_candidates(&case(), &issue, &report);

    assert_eq!(matches.len(), 1);
    assert_eq!(at(matches[0], &["fingerprint"]), "new-fingerprint");
}

#[test]
fn semantic_identity_rejects_a_different_flow_in_the_same_file() {
    let issue = json!({"snapshot": {
        "ruleId": "ssrf", "filePath": "src/app.js", "lineNumber": 12,
        "code": "req.query.url", "title": "SSRF in GET /proxy"
    }});
    let report = json!({"findings": [{
        "fingerprint": "other", "class": "ssrf", "file": "src/app.js",
        "title": "SSRF in POST /import",
        "source": {"kind": "http", "expr": "req.body.source", "line": 30},
        "sink": {"file": "src/app.js", "line": 40, "api": "fetch"}
    }]});

    assert!(matching_candidates(&case(), &issue, &report).is_empty());
}

#[test]
fn a_known_semantic_identity_never_degrades_to_heuristic_matching() {
    let issue = json!({"snapshot": {
        "ruleId": "ssrf", "filePath": "src/app.js", "lineNumber": 12,
        "code": "req.query.url", "title": "SSRF in GET /proxy"
    }});
    let report = json!({"findings": [{
        "fingerprint": "same-old-fingerprint", "identity": "jss1-different",
        "class": "ssrf", "file": "src/app.js", "title": "SSRF in GET /proxy",
        "source": {"kind": "http", "expr": "req.query.url", "line": 4},
        "sink": {"file": "src/app.js", "line": 12, "api": "fetch"}
    }]});
    let mut known = case();
    known.scanner_fingerprint = Some("same-old-fingerprint".to_owned());
    known.scanner_identity = Some("jss1-expected".to_owned());

    assert!(matching_candidates(&known, &issue, &report).is_empty());
}

#[test]
fn persisting_an_identity_migrates_a_schema_one_index() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("targets.json");
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&json!({
            "schema_version": 1,
            "targets": [{
                "repository": "owner/repo",
                "revision": "0123456789abcdef0123456789abcdef01234567",
                "fingerprints": ["old-fingerprint"],
                "cases": [{"finding_id": "finding-1", "fingerprint": "old-fingerprint"}]
            }]
        }))?,
    )?;

    persist_identity(&path, &case(), "new-fingerprint", "jss1-new-identity")?;

    let migrated: Value = read_json(&path)?;
    assert_eq!(migrated["schema_version"], 2);
    let target = &migrated["targets"][0];
    assert_eq!(
        target["fingerprints"],
        json!(["new-fingerprint", "old-fingerprint"])
    );
    assert_eq!(target["identities"], json!(["jss1-new-identity"]));
    assert_eq!(target["cases"][0]["fingerprint"], "new-fingerprint");
    assert_eq!(target["cases"][0]["identity"], "jss1-new-identity");
    Ok(())
}

#[test]
fn verified_requires_a_structured_poc() {
    let incomplete = json!({"exploitation": {"outcome": "verified"}});
    let complete = json!({
        "exploitation": {"outcome": "verified"},
        "poc": {"command": "curl http://TARGET_HOST", "evidence": "callback observed"}
    });

    assert!(!has_dynamic_proof(&incomplete));
    assert!(has_dynamic_proof(&complete));
}

#[test]
fn peer_fix_feedback_extracts_bounded_failure_evidence() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let verdict = directory.path().join("verdict.json");
    std::fs::write(
        &verdict,
        serde_json::to_vec(&json!({
            "agents": [{"conclusion": "The patch removes legitimate relay support."}],
            "dissent": ["Validate the configured relay instead of ignoring it."],
            "fix": {"status": "rejected"}
        }))?,
    )?;

    let feedback = peer_fix_feedback(&verdict).context("feedback should be extracted")?;
    assert!(feedback.contains("removes legitimate relay support"));
    assert!(feedback.contains("Validate the configured relay"));
    assert!(feedback.contains("Rejected fix status: rejected"));
    Ok(())
}

#[test]
fn replace_flag_value_changes_only_the_value_after_the_flag() {
    let mut arguments = vec![
        "--fix-attempts".to_owned(),
        "5".to_owned(),
        "--fix-timeout".to_owned(),
        "1200".to_owned(),
    ];
    replace_flag_value(&mut arguments, "--fix-attempts", "2".to_owned());
    assert_eq!(arguments, ["--fix-attempts", "2", "--fix-timeout", "1200"]);
}

#[test]
fn controller_timeout_preserves_the_full_fix_budget() {
    assert_eq!(
        dynamic_scan_timeout(false, Duration::from_secs(1200)),
        Duration::from_secs(2400)
    );
    assert_eq!(
        dynamic_scan_timeout(true, Duration::from_secs(1200)),
        Duration::from_secs(1800)
    );
}

#[test]
fn dynamic_summary_records_orchestrated_recovery_even_without_a_fix() {
    let report = json!({
        "findings": [{
            "fingerprint": "finding-1",
            "fix": {
                "outcome": "unproven",
                "rejected": [{
                    "strategy": "llm-orchestrated",
                    "reason": "the exploit still reproduces"
                }]
            }
        }]
    });

    let summary = summarize_dynamic(&report, "finding-1");
    assert!(summary.fix_orchestrated_attempted);
    assert!(!summary.fix_proven);
}

#[test]
fn dynamic_summary_exports_private_recipe_outcomes_for_governance() {
    let report = json!({
        "findings": [{
            "fingerprint": "finding-1",
            "exploitation": {
                "outcome": "verified",
                "strategy": "recipe",
                "recipe": "exploit-recipe"
            },
            "poc": {"command": "curl http://TARGET_HOST", "evidence": "marker"},
            "fix": {
                "outcome": "proven",
                "strategy": "deterministic-recipe:fix-recipe",
                "diff": "--- a/file\n+++ b/file\n",
                "rejected": [{
                    "strategy": "deterministic-recipe:rejected-recipe",
                    "reason": "benign control changed"
                }]
            }
        }]
    });

    let summary = summarize_dynamic(&report, "finding-1");
    let observed = summary
        .recipe_events
        .iter()
        .map(|event| {
            (
                event.recipe_kind.as_str(),
                event.recipe_id.as_str(),
                event.recipe_event.as_str(),
            )
        })
        .collect::<Vec<_>>();
    assert!(observed.contains(&("exploit", "exploit-recipe", "sink_reached")));
    assert!(observed.contains(&("exploit", "exploit-recipe", "oracle_verified")));
    assert!(observed.contains(&("fix", "rejected-recipe", "proof_rejected")));
    assert!(observed.contains(&("fix", "fix-recipe", "fix_proven")));
}

#[test]
fn repository_selection_accepts_head_full_revision_and_prefix() {
    let case = case();
    assert!(repository_selection_matches("OWNER/REPO", &case));
    assert!(repository_selection_matches(
        "owner/repo@0123456789abcdef0123456789abcdef01234567",
        &case
    ));
    assert!(repository_selection_matches("owner/repo@012345", &case));
    assert!(!repository_selection_matches("owner/other", &case));
    assert!(!repository_selection_matches("owner/repo@abcdef", &case));
}

#[test]
fn benchmark_identity_fields_cannot_escape_controller_paths_or_git_arguments() {
    assert!(validate_case(&case()).is_ok());

    let mut traversal = case();
    traversal.finding_id = "../../outside".to_owned();
    assert!(validate_case(&traversal).is_err());

    let mut revision = case();
    revision.revision = "--upload-pack=malicious".to_owned();
    assert!(validate_case(&revision).is_err());

    let mut source = case();
    source.file = Some("../outside.js".to_owned());
    assert!(validate_case(&source).is_err());
}

#[cfg(unix)]
#[test]
fn private_artifacts_replace_symlinks_and_protect_their_directory() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let root = tempfile::tempdir()?;
    let artifacts = root.path().join("artifacts");
    let outside = root.path().join("outside");
    std::fs::create_dir(&artifacts)?;
    std::fs::write(&outside, "keep")?;
    let artifact = artifacts.join("diagnostic.json");
    symlink(&outside, &artifact)?;

    atomic_private_write(&artifact, b"diagnostic")?;

    assert_eq!(std::fs::read_to_string(&outside)?, "keep");
    assert_eq!(std::fs::read_to_string(&artifact)?, "diagnostic");
    assert!(
        !std::fs::symlink_metadata(&artifact)?
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::metadata(&artifacts)?.permissions().mode() & 0o777,
        0o700
    );
    Ok(())
}

#[test]
fn agent_transcripts_are_bounded_but_the_pipe_is_fully_drained() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let transcript = directory.path().join("agent.jsonl");
    copy_bounded(std::io::Cursor::new(vec![b'x'; 128]), &transcript, 16)?;

    let output = std::fs::read(&transcript)?;
    assert_eq!(output.get(..16), Some([b'x'; 16].as_slice()));
    assert!(output.ends_with(b"[jsspector: transcript truncated]\n"));
    Ok(())
}

#[test]
fn repair_patches_may_not_name_the_benchmark_project() {
    let diff = "+++ b/crates/jss-frontend/src/taint/tests.rs\n\
                +    // Widget-Hub: regex allowlist before path.join\n\
                +    let owner = \"acmelabs\";\n\
                 context line mentioning widget-hub is not added\n";
    let never = |_: &str| false;
    assert_eq!(
        leaked_project_names(diff, "acmelabs/widget-hub", never),
        ["acmelabs", "widget-hub"]
    );
    assert_eq!(
        leaked_project_names(diff, "https://github.com/acmelabs/widget-hub.git", never),
        ["acmelabs", "widget-hub"]
    );
    // A name JSSpector already uses is vocabulary (a modeled framework), not an identity leak.
    let known = |name: &str| name == "widget-hub";
    assert_eq!(
        leaked_project_names(diff, "acmelabs/widget-hub", known),
        ["acmelabs"]
    );
    // Tokens must stand alone, and very short names are not judged.
    let neutral = "+    // A repository handler in my-repo-tools, then an api call\n";
    assert!(leaked_project_names(neutral, "someone/repo", never).is_empty());
    assert!(leaked_project_names(neutral, "someone/api", never).is_empty());
    assert!(names_token("see Widget-Hub.", "widget-hub"));
    assert!(!names_token("widget-hub-fork", "widget-hub"));
}
