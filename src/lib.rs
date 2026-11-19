// Copyright (C) 2026 gabkhanfig
// SPDX-License-Identifier: GPL-2.0-only

pub mod backend;
pub mod cli;
pub mod file_lock;
pub mod global_paths;
pub mod orphan;
pub mod run;
pub mod run_state;
pub mod transfer_lock;
pub mod util;
pub mod vm_image;
// pub mod web;
pub mod client;
pub mod yaml;

use anyhow::Context;
use global_paths::VciGlobalPaths;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::{eprintln, println, unreachable};

use argh::FromArgs;

use crate::util::git::GitInfo;

/// PID of the QEMU process running the qcow2 for `virtci boot` (no --clone).
pub static QEMU_BOOT_GRACEFUL_PID: OnceLock<u32> = OnceLock::new();

/// Set once at startup when `-q`/`--quiet` is passed. Read by `quiet_flag_helper()`.
pub static QUIET_FLAG: OnceLock<bool> = OnceLock::new();

/// `args` should not contain the command/executable name.
///
/// For instance, if you're testing `virtci import hello.tar`, the `args` should be
/// `["import", "hello.tar"]`.
pub fn run_virtci_with_args(paths: &VciGlobalPaths, args: &[&str]) {
    let cli_args = cli::Args::from_args(&["virtci"], args).expect("Failed to parse args");
    run_virtci(paths, cli_args);
}

pub fn run_virtci_cli(paths: &VciGlobalPaths) {
    run_virtci(paths, argh::from_env());
}

/// Prints the VirtCI version information
pub fn print_version_cli() {
    let describe = env!("VIRTCI_GIT_DESCRIBE");
    if describe.is_empty() {
        println!("VirtCI version {}", env!("CARGO_PKG_VERSION"));
    } else {
        println!("VirtCI version: {describe}");
    }
}

/// It prints the message unless quiet mode is on.
pub fn quiet_flag_helper(print_lines: &str) {
    if let Some(true) = QUIET_FLAG.get() {
        return;
    }
    println!("{print_lines}");
}

fn run_virtci(paths: &VciGlobalPaths, args: cli::Args) {
    if args.version {
        print_version_cli();
        return;
    }
    let Some(ref command) = args.command else {
        eprintln!("No command provided. Run --help for more information.");
        std::process::exit(1);
    };
    if args.quiet || command.quiet() {
        let _ = crate::QUIET_FLAG.set(true);
    }

    if let Err(e) = std::fs::create_dir_all(&paths.temp) {
        eprintln!(
            "Warning: failed to create temp directory {}: {e}",
            paths.temp.display()
        );
    }

    let orphans: orphan::OrphanTracker = orphan::OrphanTracker::new();
    setup_signal_handlers(orphans.clone());

    backend::qemu::cleanup_stale_qemu_files(paths);
    backend::tart::cleanup_stale_tart_clones(&paths.temp);
    vm_image::edit::reconcile(paths);

    // handles cases that exits early
    match args.command {
        None => {
            eprintln!("No command provided. Run --help for more information.");
            std::process::exit(1);
        }
        Some(cli::Command::Version(_)) => print_version_cli(),

        Some(cli::Command::Run(run_args)) => {
            run_workflow_command(&run_args, paths, &orphans);
        }
        Some(cli::Command::Setup(setup_args)) => {
            run_setup(&setup_args, paths);
        }
        Some(cli::Command::Cleanup(cleanup_args)) => {
            run_cleanup(cleanup_args, paths);
        }
        Some(cli::Command::List(list_args)) => {
            vm_image::list::run_list(list_args.verbose, paths);
        }
        Some(cli::Command::Export(export_args)) => {
            if let Err(e) =
                vm_image::export::run_export(&export_args.name, export_args.output, paths)
            {
                eprintln!("Export failed: {e}");
                std::process::exit(1);
            }
        }
        Some(cli::Command::Import(import_args)) => {
            if let Err(e) =
                vm_image::import::run_import(&import_args.archive, paths, import_args.system)
            {
                eprintln!("Import failed: {e}");
                std::process::exit(1);
            }
        }
        Some(cli::Command::Active(_)) => {
            run_state::run_active(&paths.temp);
        }
        Some(cli::Command::Remove(remove_args)) => {
            vm_image::remove::run_remove(&remove_args, paths);
        }
        Some(cli::Command::Clone(clone_args)) => {
            if let Err(e) = vm_image::clone::run_clone(&clone_args, paths) {
                eprintln!("Clone failed: {e}");
                std::process::exit(1);
            }
        }
        Some(cli::Command::Edit(edit_args)) => {
            if let Err(e) = vm_image::edit::run_edit(&edit_args, paths) {
                eprintln!("Edit failed: {e}");
                std::process::exit(1);
            }
        }
        Some(cli::Command::Boot(boot_args)) => {
            vm_image::boot::run_boot(&boot_args, paths, &orphans);
        }
        Some(cli::Command::Shell(shell_args)) => {
            run_state::run_shell(&shell_args, &paths.temp);
        }
        Some(cli::Command::Copy(copy_args)) => {
            if let Err(e) = run_state::run_copy(&copy_args, &paths.temp) {
                eprintln!("Copy failed: {e}");
                std::process::exit(1);
            }
        }
        Some(cli::Command::Serve(_serve_args)) => {
            // let mut config = crate::web::ServerConfig::default();
            // if let Some(port) = serve_args.port {
            //     config.port = port;
            // }

            // if !serve_args.s3_url.is_empty() {
            //     config.s3 = serve_args.s3_url;
            // }

            // web::serve(&config);
            println!("soon!");
        }
        Some(cli::Command::InspectIso(iso_args)) => {
            if let Err(e) = client::iso::inspect_iso(&iso_args.file) {
                eprintln!("Failed to inspect ISO: {e:#}");
                std::process::exit(1);
            }
        }
    }
}

fn run_setup(args: &cli::SetupArgs, paths: &VciGlobalPaths) {
    if let Some(ref from_path) = args.from {
        if let Err(e) = vm_image::run_from_file(from_path, paths, args.name.as_deref(), args.system)
        {
            eprintln!("Setup failed: {e}");
            std::process::exit(1);
        }
        return;
    }

    assert!(
        !(args.qemu && args.tart),
        "Error: specify either --qemu or --tart, not both."
    );

    assert!(
        !(!args.qemu && !args.tart),
        "Error: specify a backend with --qemu or --tart, and optionally provide --from <config.json>."
    );

    if args.tart && args.system {
        eprintln!(
            "Error: --system is not supported for Tart-backed images. Tart stores VM data in per-user storage (~/.tart/vms/), so a system-wide config would point at data that other users cannot access."
        );
        std::process::exit(1);
    }

    if args.qemu
        && let Err(e) = vm_image::setup_qemu::run_interactive_setup(paths, args.system)
    {
        panic!("Setup failed: {e}");
    }

    #[cfg(target_os = "macos")]
    {
        if args.tart
            && let Err(e) = vm_image::setup_tart::run_interactive_setup(paths, args.system)
        {
            panic!("Setup failed: {e}");
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        assert!(!args.tart, "Tart setup is only available on macOS.");
    }
}

fn run_jobs(jobs: Vec<run::Job>, paths: &VciGlobalPaths) {
    use colored::Colorize;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Failed to create tokio runtime");

    let mut failed = false;

    for mut job in jobs {
        let job_name = job.name.clone();
        println!("{}", format!("=== Job {job_name} ===").cyan().bold());

        let result = rt.block_on(job.run(paths));

        match result {
            Ok(()) => println!(
                "{}\n",
                format!("=== Job {job_name} completed ===").green().bold()
            ),
            Err(e) => {
                eprintln!(
                    "{}",
                    format!("=== Job {job_name} failed: {e:#} ===").red().bold()
                );
                failed = true;
                break;
            }
        }
    }

    backend::qemu::cleanup_stale_qemu_files(paths);
    backend::tart::cleanup_stale_tart_clones(&paths.temp);

    if failed {
        std::process::exit(1);
    }

    println!("{}", "All jobs completed successfully".green().bold());
}

fn run_cleanup(args: cli::CleanupArgs, paths: &VciGlobalPaths) {
    use colored::Colorize;
    use std::io::{self, Write};

    // Mirrors `cleanup_stale_qemu_files()`
    #[cfg(target_os = "windows")]
    let temp_dirs: Vec<PathBuf> = {
        let mut dirs = vec![paths.temp.clone()];
        if let Some(wsl) = &paths.wsl {
            dirs.push(wsl.to_unc(&wsl.temp));
        }
        dirs
    };
    #[cfg(not(target_os = "windows"))]
    let temp_dirs: Vec<PathBuf> = vec![paths.temp.clone()];

    let files: Vec<PathBuf> = temp_dirs
        .iter()
        .flat_map(|dir| find_vci_temp_files(dir))
        .collect();

    if files.is_empty() {
        println!("{}", "No temporary VirtCI files found".dimmed());
        return;
    }

    if args.list {
        println!(
            "{}",
            format!("Found {} temporary VirtCI file(s):", files.len()).cyan()
        );
        for file in &files {
            println!("  {}", file.display());
        }
        return;
    }

    if args.force {
        for file in &files {
            match std::fs::remove_file(file) {
                Ok(()) => println!("{} {}", "Deleted:".green(), file.display()),
                Err(e) => eprintln!("{} {}: {}", "Failed to delete:".red(), file.display(), e),
            }
        }
        return;
    }

    // confirm each deletion, very important
    println!(
        "{}",
        format!("Found {} temporary VirtCI file(s)", files.len()).cyan()
    );
    for file in &files {
        print!("Delete {}? [y/N] ", file.display());
        io::stdout().flush().ok();

        let mut input = String::new();
        if io::stdin().read_line(&mut input).is_ok() {
            let input = input.trim().to_lowercase();
            if input == "y" || input == "yes" {
                match std::fs::remove_file(file) {
                    Ok(()) => println!("{}", "  Deleted".green()),
                    Err(e) => eprintln!("{} {}", "  Failed:".red(), e),
                }
            } else {
                println!("{}", "  Skipped".dimmed());
            }
        }
    }
}

fn find_vci_temp_files(temp_dir: &std::path::Path) -> Vec<PathBuf> {
    let mut files = Vec::new();

    if let Ok(entries) = std::fs::read_dir(temp_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let ext = std::path::Path::new(name)
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();

                let is_vci_file = (name.starts_with("vci-") || name.starts_with("vci_"))
                    && matches!(ext.as_str(), "qcow2" | "lock" | "fd" | "log");

                if is_vci_file {
                    files.push(path);
                }
            }
        }
    }

    files
}

fn setup_signal_handlers(orphans: orphan::OrphanTracker) {
    // background thread handles signals (kinda silly but whatever, tokio you do you)
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("Failed to create signal handler runtime");

        rt.block_on(async {
            signal_handler(orphans).await;
        });
    });
}

async fn signal_handler(orphans: orphan::OrphanTracker) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        const GRACEFUL_TIMEOUT_SECS: u64 = 30;

        let mut sigint = signal(SignalKind::interrupt()).unwrap();
        let mut sigterm = signal(SignalKind::terminate()).unwrap();
        let mut sighup = signal(SignalKind::hangup()).unwrap();
        let mut sigquit = signal(SignalKind::quit()).unwrap();

        let mut graceful_attempted = false;
        loop {
            let timed_out = tokio::select! {
                _ = sigint.recv() => false,
                _ = sigterm.recv() => false,
                _ = sighup.recv() => false,
                _ = sigquit.recv() => false,
                () = tokio::time::sleep(std::time::Duration::from_secs(GRACEFUL_TIMEOUT_SECS)),
                    if graceful_attempted => true,
            };

            if timed_out {
                if let Some(&pid) = QEMU_BOOT_GRACEFUL_PID.get() {
                    eprintln!(
                        "\n[VirtCI] QEMU did not exit within {GRACEFUL_TIMEOUT_SECS}s after SIGTERM. Sending SIGKILL so qcow2 may be left with the in-use bit set."
                    );
                    let _ = std::process::Command::new("kill")
                        .arg("-KILL")
                        .arg(pid.to_string())
                        .status();
                }
                orphans.kill_all();
                std::process::exit(1);
            }

            if !graceful_attempted && let Some(&pid) = QEMU_BOOT_GRACEFUL_PID.get() {
                let sent = std::process::Command::new("kill")
                    .arg("-TERM")
                    .arg(pid.to_string())
                    .status()
                    .is_ok_and(|s| s.success());
                if sent {
                    eprintln!(
                        "\n[VirtCI] SIGTERM sent to QEMU; waiting for clean qcow2 close (up to {GRACEFUL_TIMEOUT_SECS}s). Press CTRL+C again to force-exit."
                    );
                    graceful_attempted = true;
                    continue;
                }
            }

            orphans.kill_all();
            std::process::exit(1);
        }
    }

    #[cfg(windows)]
    {
        // TODO Some WSL chicanery
        use tokio::signal::windows;

        let mut ctrl_c = windows::ctrl_c().unwrap();
        let mut ctrl_break = windows::ctrl_break().unwrap();
        let mut ctrl_close = windows::ctrl_close().unwrap();
        let mut ctrl_shutdown = windows::ctrl_shutdown().unwrap();

        tokio::select! {
            _ = ctrl_c.recv() => {},
            _ = ctrl_break.recv() => {},
            _ = ctrl_close.recv() => {},
            _ = ctrl_shutdown.recv() => {},
        }

        orphans.kill_all();
        std::process::exit(1);
    }
}

fn run_workflow_command(
    args: &cli::RunArgs,
    paths: &VciGlobalPaths,
    orphans: &orphan::OrphanTracker,
) {
    use colored::Colorize;

    let extra_env: Option<HashMap<String, String>> = {
        if args.no_env_file {
            if args.env_file.is_some() {
                eprintln!(
                    "[VirtCI Warning]: Used `--env-file` and `--no-env-file`. Respecting \
            `--no-env-file`. If this is a mistake, please omit `--no-env-file`."
                );
            }
            None
        } else {
            let load: run::env::EnvLoad = if let Some(env_file) = &args.env_file {
                run::env::EnvLoad::File {
                    path: env_file.clone(),
                }
            } else {
                run::env::EnvLoad::DotEnvCwd
            };
            let res = run::env::load_extra_env_vars(&load);
            if let Err(e) = res.as_ref() {
                eprintln!("Failed to get environment variables {e}. Continuing without them.");
            }
            res.ok()
        }
    };

    let contents = std::fs::read_to_string(&args.workflow).unwrap_or_else(|e| {
        eprintln!(
            "{}",
            format!(
                "Failed to read workflow file {}: {e}",
                args.workflow.display()
            )
            .red()
        );
        std::process::exit(1);
    });

    let diagnostics = run::validate::validate_workflow_str(&contents, paths);
    run::validate::print_diagnostics(&diagnostics);
    let has_errors = run::validate::has_errors(&diagnostics);

    if args.validate {
        // Exit non-zero only when validation found errors, warnings are fine and just exit 0.
        std::process::exit(i32::from(has_errors));
    }

    if has_errors {
        eprintln!(
            "{}",
            "Aborting run: fix the workflow errors above before running."
                .red()
                .bold()
        );
        std::process::exit(1);
    }

    std::fs::create_dir_all(&paths.temp).unwrap_or_else(|e| {
        eprintln!(
            "{}",
            format!(
                "Failed to create temp directory {}: {e}",
                paths.temp.display()
            )
            .red()
        );
        std::process::exit(1);
    });

    let jobs = extract_yaml_workflows(args, &contents, paths, orphans, extra_env.as_ref())
        .unwrap_or_else(|e| {
            eprintln!("{}", format!("{e:?}").red());
            std::process::exit(1);
        });
    run_jobs(jobs, paths);
}

fn load_image_description(
    image_name: &str,
    paths: &VciGlobalPaths,
) -> anyhow::Result<vm_image::ImageDescription> {
    let home = paths.resolve_image_home(image_name).with_context(|| {
        let searched = paths
            .image_homes()
            .iter()
            .map(|h| h.path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        format!("Failed to load image description '{image_name}' (looked in: {searched})")
    })?;

    #[cfg(target_os = "windows")]
    let home_wsl_distro = home.wsl_distro.clone();

    let vci_path = home.path;
    let contents = std::fs::read_to_string(&vci_path)
        .with_context(|| format!("Failed to read image description at {}", vci_path.display()))?;
    let mut desc: vm_image::ImageDescription = serde_json::from_str(&contents)
        .with_context(|| format!("Failed to parse image description '{image_name}'"))?;
    desc.name = image_name.to_string();

    #[cfg(target_os = "windows")]
    {
        desc.wsl_distro = home_wsl_distro;
    }

    Ok(desc)
}

fn extract_yaml_workflows(
    args: &cli::RunArgs,
    contents: &str,
    paths: &VciGlobalPaths,
    orphans: &orphan::OrphanTracker,
    extra_env: Option<&HashMap<String, String>>,
) -> anyhow::Result<Vec<run::Job>> {
    use colored::Colorize;

    let workflow: yaml::Workflow =
        yaml::parse_workflow(contents).context("Failed to parse workflow YAML")?;

    let git_info = GitInfo::detect();
    // NO CACHE FOR FORKS
    let is_fork = util::git::is_fork_or_external_pr();
    let workflow_hash = blake3::hash(contents.as_bytes()).to_hex().to_string();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let mut jobs = Vec::<run::Job>::new();
    for (name, yaml_job) in workflow {
        run::validate_run_name(&name)?;

        let image_name = if let Some(img) = &args.image {
            img
        } else {
            &yaml_job.image
        };

        let image_desc = load_image_description(image_name, paths)?;

        let cpus: u32 = yaml_job.cpus.unwrap_or_else(cli::default_cpus);
        anyhow::ensure!(cpus > 0, "Job '{name}': cpus must be positive and non-zero");

        let memory_mb = match yaml_job.memory.as_deref() {
            Some(s) => cli::parse_mem_mb(s)
                .with_context(|| format!("Job '{name}': failed to parse memory '{s}'"))?,
            None => cli::DEFAULT_MEM_MB,
        };
        anyhow::ensure!(
            memory_mb > 0,
            "Job '{name}': memory must be positive and non-zero"
        );

        let disk_gb = match yaml_job.disk.as_deref() {
            Some(s) => {
                let gb = cli::parse_disk_gb(s)
                    .with_context(|| format!("Job '{name}': failed to parse disk '{s}'"))?;
                anyhow::ensure!(gb > 0, "Job '{name}': disk must be positive and non-zero");
                Some(gb)
            }
            None => None,
        };

        let steps = yaml_job
            .steps
            .iter()
            .map(|step| resolve_step(&name, step))
            .collect::<anyhow::Result<Vec<run::Step>>>()?;

        anyhow::ensure!(
            !steps.is_empty(),
            "Job '{name}': must have at least one step"
        );

        // Decide cache stuff now.
        let root_dir = global_paths::TargetPath {
            path: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            #[cfg(target_os = "windows")]
            wsl_distro: None,
        };
        let base_image_marker = backend::qemu::backend::base_image_marker(paths, &image_desc);
        let caching_requested = yaml_job.cache.is_some();
        let cache_cfg = yaml_job.cache.clone().unwrap_or_default();
        let cache_fingerprint = run::cache::metadata::Fingerprint::capture(
            &cache_cfg,
            &root_dir,
            workflow_hash.clone(),
            base_image_marker,
        );
        let cache_ttl_secs = match cache_cfg.max_age.as_deref() {
            Some(s) => run::cache::parse_max_age(s)
                .map_err(|e| eprintln!("Warning: Job '{name}': invalid cache.max_age: {e}"))
                .ok(),
            None => None,
        };

        let backend: Box<dyn backend::VmBackend> = match &image_desc.backend {
            vm_image::BackendConfig::Qemu(_) => {
                let namespace = run::cache::CacheNamespace::resolve(
                    args.no_cache,
                    is_fork,
                    args.cache_namespace.as_deref(),
                    git_info.as_ref(),
                );
                let image_id = run::cache::image_id(&image_desc);
                let cache_root = backend::qemu::backend::cache_root_for_image(paths, &image_desc);
                let cache_hit = caching_requested
                    && match &namespace {
                        run::cache::CacheNamespace::Enabled { namespace: ns } => {
                            let slot = run::cache::slot_dir(&cache_root, ns, &name, &image_id);
                            run::cache::metadata::CacheMetadata::read_from_slot(&slot)
                                .is_some_and(|m| m.is_fresh_hit(&cache_fingerprint, now_secs))
                        }
                        run::cache::CacheNamespace::Disabled(_) => false,
                    };
                let cache_plan = run::cache::CachePlan::new(
                    &namespace,
                    &cache_root,
                    &name,
                    &image_id,
                    caching_requested,
                    cache_hit,
                );
                match &cache_plan {
                    run::cache::CachePlan::Consume { .. } => println!(
                        "{}",
                        format!("Cache hit for job '{name}' so booting from cached VM state.")
                            .dimmed()
                    ),
                    run::cache::CachePlan::Produce { namespace } => println!(
                        "{}",
                        format!(
                            "Cache miss for job '{name}' (namespace '{namespace}') so will cache on \
                             success."
                        )
                        .dimmed()
                    ),
                    run::cache::CachePlan::Disabled => {}
                }

                let mut b = backend::qemu::backend::QemuBackend::new(
                    name.clone(),
                    image_desc,
                    paths,
                    true,
                    cache_plan,
                    false,
                    backend::qemu::backend::SerialKind::File,
                    orphans.clone(),
                )
                .with_context(|| format!("Failed to create QEMU backend for job '{name}'"))?;
                b.start_config.cpus = Some(cpus);
                b.start_config.memory_mb = Some(memory_mb);
                b.start_config.disk_gb = disk_gb;
                Box::new(b)
            }
            vm_image::BackendConfig::Tart(_) => Box::new(
                backend::tart::TartBackend::new(
                    name.clone(),
                    image_desc,
                    cpus,
                    memory_mb,
                    disk_gb,
                    paths,
                )
                .with_context(|| format!("Failed to create Tart backend for job '{name}'"))?,
            ),
        };

        jobs.push(run::Job {
            name,
            backend,
            disk_gb,
            host_env: yaml_job.host_env,
            extra_env: extra_env.cloned(),
            steps,
            ssh_retry_budget: None,
            timeout_mech: None,
            git_info: git_info.clone(),
            cache_fingerprint,
            cache_ttl_secs,
            no_ignore: args.no_ignore,
        });
    }

    Ok(jobs)
}

/// Resolve a parsed YAML step into an executable [`run::Step`].
fn resolve_step(job_name: &str, step: &yaml::Step) -> anyhow::Result<run::Step> {
    let kind = match step
        .validate()
        .map_err(|e| anyhow::anyhow!("Job '{job_name}': {e}"))?
    {
        yaml::StepKind::Run(s) => run::StepKind::Run(s),
        yaml::StepKind::Copy(c) => run::StepKind::Copy(c),
        yaml::StepKind::Restart(r) => {
            let memory_mb = match r.memory.as_deref() {
                Some(s) => Some(cli::parse_mem_mb(s).with_context(|| {
                    format!("Job '{job_name}': failed to parse restart memory '{s}'")
                })?),
                None => None,
            };
            let disk_gb = match r.disk.as_deref() {
                Some(s) => Some(cli::parse_disk_gb(s).with_context(|| {
                    format!("Job '{job_name}': failed to parse restart disk '{s}'")
                })?),
                None => None,
            };
            run::StepKind::Restart(yaml::ResolvedRestart {
                offline: r.offline,
                cpus: r.cpus,
                memory_mb,
                disk_gb,
            })
        }
    };

    let timeout = {
        if let Some(s) = step.timeout.as_deref() {
            yaml::try_parse_timeout_seconds(s)?
        } else {
            None
        }
    };
    Ok(run::Step {
        name: step.name.clone(),
        kind,
        workdir: step.workdir.clone(),
        timeout,
        env: step.env.clone(),
        continue_on_error: step.continue_on_error,
        skip_if_cached: step.skip_if_cached,
    })
}
