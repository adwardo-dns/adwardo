#![forbid(unsafe_code)]

mod api;
mod auth;
mod config;
mod control;
mod history;
mod logging;
mod manage;
mod vendors;

use vendors::Platform;

use std::env;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use adwardo_dns::{Active, Resolver, Server, Stats};
use adwardo_filter::Notice;
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use config::{Paths, Prepared};
use control::Control;
use logging::Failure;

type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;

const HELP: &str = "\
adwardo [options]
  -c, --config PATH       YAML config (default WORK/Adwardo.yaml)
  -w, --work-dir PATH     Base for local lists (default current directory)
      --scratch-dir PATH  Private list storage (default WORK/.adwardo)
      --init-config       Create a private local dashboard and DNS config interactively
      --healthcheck       Check the dashboard at 127.0.0.1:3000 and exit
      --show-initial-password    Print ./initial-password (standalone)
      --remove-initial-password  Delete ./initial-password (standalone)
      --check-config      Validate config and lists or preview an import without saving
      --import-config PATH  Validate and copy to WORK/Adwardo.yaml, then exit
      --allow-partial     With --import-config, skip and report unknown settings
  -h, --help              Show this help
      --glinet            Use router login and save edits in GL.iNet config.yaml
  -l, --logfile syslog    Use GL.iNet procd stderr logging
      --version           Print version

Normal startup without -c creates missing WORK/Adwardo.yaml and WORK/initial-password.
Set ADWARDO_UPSTREAM before first start to override Cloudflare (1.1.1.1 and 1.0.0.1).
SIGHUP reloads lists and DNS settings. SIGINT and SIGTERM stop the server.";

fn main() -> ExitCode {
    let result = if let Err(e) = start() {
        if tracing::dispatcher::has_been_set() {
            Failure::fatal(e.as_ref());
        } else {
            eprintln!("adwardo: {e}");
        }
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    };
    logging::finish();
    result
}

fn start() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let standalone = args.len() == 1;
    let mut work = env::current_dir()?;
    let mut config = None;
    let mut scratch = None;
    let mut platform = Platform::Native;
    let mut syslog = false;
    let mut check = false;
    let mut init = false;
    let mut import = None;
    let mut allow_partial = false;
    while let Some(arg) = args.next() {
        let mut path = || {
            args.next()
                .map(PathBuf::from)
                .ok_or("missing path argument")
        };
        match arg.to_str() {
            Some("-c" | "--config") => config = Some(path()?),
            Some("-w" | "--work-dir") => work = path()?,
            Some("--scratch-dir") => scratch = Some(path()?),
            Some("--glinet") => platform = Platform::GlInet,
            Some("--healthcheck") => return healthcheck(),
            // Only explicit local invocations may read or remove the first-run file.
            Some("--show-initial-password") if standalone => {
                return config::initial_password(&work, false);
            }
            Some("--remove-initial-password") if standalone => {
                return config::initial_password(&work, true);
            }
            // Accepted for existing firmware launchers.
            Some("--no-check-update") => {}
            Some("-l" | "--logfile") => {
                if args.next().is_none_or(|value| value != "syslog") {
                    return Err("only -l syslog is supported under GL.iNet procd".into());
                }
                syslog = true;
            }
            Some("--check-config") => check = true,
            Some("--init-config") => init = true,
            Some("--import-config") => import = Some(path()?),
            Some("--allow-partial") => allow_partial = true,
            Some("--version") => {
                println!("adwardo {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Some("-h" | "--help") => {
                println!("{HELP}");
                return Ok(());
            }
            _ => return Err(format!("unknown argument {arg:?}\n{HELP}").into()),
        }
    }
    let glinet = platform == Platform::GlInet;
    if syslog && !glinet {
        return Err("-l syslog requires --glinet under procd".into());
    }
    if init && (check || glinet || import.is_some() || config.is_some()) {
        return Err("--init-config only creates a new native Adwardo.yaml".into());
    }
    if glinet && import.is_some() {
        return Err("--glinet reads the existing configuration without importing it".into());
    }
    if allow_partial && import.is_none() {
        return Err("--allow-partial requires --import-config".into());
    }
    if import.is_some() && config.is_some() {
        return Err("--import-config cannot be combined with --config".into());
    }
    if !init && !check && import.is_none() {
        logging::init()?;
    }
    let automatic = platform == Platform::Native && config.is_none();
    let (paths, _scratch_guard) = platform.paths(work, config, scratch)?;
    if init {
        return setup(&paths);
    }
    if check {
        let checks = match import {
            Some(source) => config::preview(&paths, &source, allow_partial)?.1,
            None => config::check(&paths)?,
        };
        for (&id, list) in &checks.lists {
            if let Some(line) = list.final_mask_without_newline {
                eprintln!(
                    "filter {id} line {line} (Adwardo applies the final rule without a newline. AdGuard Home may skip it.)"
                );
            }
            for (line, notice) in &list.notices {
                match notice {
                    Notice::ExactBareName => eprintln!(
                        "filter {id} line {line} (AdGuard Home may match this bare name as a substring. Use lowercase for an exact match in Adwardo or an explicit wildcard for substring matching.)"
                    ),
                    Notice::NonAsciiCname => eprintln!(
                        "filter {id} line {line} (UTF-8 CNAME target can cause SERVFAIL. Use punycode.)"
                    ),
                    Notice::NumericEscape => eprintln!(
                        "filter {id} line {line} (AdGuard Home may miss a numeric regex escape. Use a literal or braced hex escape.)"
                    ),
                    Notice::CompetingCname {
                        other_id,
                        other_line,
                    } => eprintln!(
                        "filter {id} line {line} (CNAME overlaps filter {other_id} line {other_line}. Check which target should apply.)"
                    ),
                }
            }
            for diagnostic in &list.counts.diagnostics {
                eprintln!(
                    "filter {id} line {} ({})",
                    diagnostic.line, diagnostic.reason
                );
            }
        }
        if checks.checker.overlap_limited {
            eprintln!("CNAME overlap check reached its limit. Some rules were not compared.");
        }
        println!("configuration valid, {} active lists", checks.lists.len());
        return Ok(());
    }
    if let Some(source) = import {
        config::import(&paths, &source, allow_partial)?;
        println!("created {}", paths.config.display());
        return Ok(());
    }
    if automatic && config::missing(&paths.config) {
        config::first_run(&paths).map_err(|e| Failure::context("first_run", e))?;
        tracing::info!(target: "adwardo", event = "first_run",
            "Created Adwardo.yaml. Save the admin password from initial-password in the work directory and remove the password file.");
    }
    let initial = config::prepare(&paths, None)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()?;
    let result = runtime.block_on(run(paths, initial));
    runtime.shutdown_timeout(Duration::from_secs(3));
    result
}

fn healthcheck() -> Result<()> {
    let response = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(2)))
        .build()
        .new_agent()
        .get("http://127.0.0.1:3000/")
        .header("Accept-Encoding", "gzip")
        .call()?;
    if response.status() != hyper::StatusCode::OK {
        return Err("dashboard health check failed".into());
    }
    Ok(())
}

fn setup(paths: &Paths) -> Result<()> {
    let mut output = io::stdout().lock();
    if !io::stdin().is_terminal() || !output.is_terminal() {
        return Err("--init-config needs a private interactive terminal".into());
    }
    if paths.config.try_exists()? {
        return Err(format!(
            "{} already exists, refusing to overwrite it",
            paths.config.display()
        )
        .into());
    }
    writeln!(
        output,
        "Setup prints a new admin password here once. Use a private terminal."
    )?;
    write!(
        output,
        "DNS upstream (press Enter for Cloudflare 1.1.1.1 and 1.0.0.1) > "
    )?;
    output.flush()?;
    let mut line = String::new();
    if io::stdin().lock().take(2049).read_line(&mut line)? == 0 {
        return Err("setup cancelled".into());
    }
    if line.len() > 2048 {
        return Err("upstream is too long".into());
    }
    let upstream = line.trim();
    let password = config::initialize(paths, (!upstream.is_empty()).then_some(upstream))?;
    writeln!(output, "Created {}", paths.config.display())?;
    writeln!(
        output,
        "Dashboard http://127.0.0.1:3000/   DNS 127.0.0.1:1053"
    )?;
    writeln!(output, "Save this password for admin now > {password}")?;
    writeln!(
        output,
        "Start the server with the same work directory and no --init-config."
    )?;
    Ok(())
}

async fn build_resolver(prepared: &Prepared, stats: &Arc<Stats>) -> Result<Arc<Resolver>> {
    let mut resolver = Resolver::new(
        prepared.settings.clone(),
        prepared.engine.clone(),
        stats.clone(),
    )
    .await?;
    if let Some(history) = &prepared.policy.history {
        resolver = resolver.with_observer(history.clone());
    }
    if prepared
        .bind
        .dns
        .iter()
        .any(|addr| resolver.forwards_to(*addr))
    {
        return Err("resolved upstream points to this DNS listener".into());
    }
    Ok(Arc::new(resolver))
}

async fn run(paths: Paths, mut initial: Prepared) -> Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let hangup = signal(SignalKind::hangup())?;
    let stats = Arc::new(Stats::default());
    let resolver = build_resolver(&initial, &stats)
        .await
        .map_err(|e| Failure::context("resolver", e))?;
    let active = Arc::new(RwLock::new(resolver));
    let server = Server::bind(&initial.bind.dns, 128)
        .await
        .map_err(|e| Failure::context("dns_bind", e.into()))?;
    let (tx, edits) = mpsc::channel(1);
    let control = Arc::new(Control::new(
        initial.bind.clone(),
        initial.policy.clone(),
        stats.clone(),
        tx,
    ));

    let (stop, shutdown) = watch::channel(false);
    let mut tasks = JoinSet::new();
    let listener = match control.bind.http {
        Some(address) => Some(
            TcpListener::bind(address)
                .await
                .map_err(|e| Failure::context("http_bind", e.into()))?,
        ),
        None => None,
    };
    initial.commit().await?;
    if let Some(listener) = listener {
        tasks.spawn(control.clone().serve(listener, shutdown.clone()));
    }
    tasks.spawn(server.serve(active.clone(), shutdown));
    tracing::info!(target: "adwardo", event = "ready", listeners = control.bind.dns.len(),
        dashboard = control.bind.http.is_some(), "DNS service ready");

    tokio::select! {
        _ = interrupt.recv() => {},
        _ = terminate.recv() => {},
        _ = reloads(hangup, paths, active, initial, control, edits) => {},
        _ = logging::report(&stats) => unreachable!(),
        Some(result) = tasks.join_next() => {
            let error = match result {
                Ok(Ok(())) => Failure::new("serve", "unexpected_exit"),
                Ok(Err(err)) => Failure::io("serve", &err),
                Err(_) => Failure::new("serve", "task_failed"),
            };
            return Err(error.diagnostic("server stopped unexpectedly"));
        }
    }
    stop.send_replace(true);
    while let Some(result) = tasks.join_next().await {
        result
            .map_err(|e| Failure::context("serve", e.into()))?
            .map_err(|e| Failure::context("serve", e.into()))?;
    }
    tracing::info!(target: "adwardo", event = "shutdown", "DNS service stopped");
    Ok(())
}

// Use the same writer as SIGHUP and subscriptions. No DNS lock during I/O.
async fn apply_access(
    paths: Paths,
    body: hyper::body::Bytes,
    current: &mut Arc<Prepared>,
    active: &Active,
    control: &Control,
    retired: &mut Weak<Resolver>,
) -> std::result::Result<(), config::EditError> {
    use config::EditError;
    let current = Arc::get_mut(current).ok_or(EditError::Conflict)?;
    let expected = current.revision.ok_or(EditError::ReadOnly)?;
    let Some(change) = tokio::task::spawn_blocking(move || {
        config::save_access(paths.platform, &paths.config, expected, &body)
    })
    .await
    .map_err(|_| EditError::Storage)??
    else {
        return Ok(());
    };
    current.policy.access_list = change.policy.access_list;
    current.revision = Some(change.revision);
    current.settings.access = change.access.clone();
    let mut slot = active.write().unwrap_or_else(|e| e.into_inner());
    *retired = Arc::downgrade(&slot);
    let next = Arc::new(slot.with_access(change.access));
    let old = std::mem::replace(&mut *slot, next);
    control.publish(current.policy.clone());
    drop(slot);
    drop(old);
    Ok(())
}

fn publish(
    active: &Active,
    control: &Control,
    retired: &mut Weak<Resolver>,
    resolver: Arc<Resolver>,
    next: &Prepared,
) {
    let mut slot = active.write().unwrap_or_else(|e| e.into_inner());
    *retired = Arc::downgrade(&slot);
    let old = std::mem::replace(&mut *slot, resolver);
    control.publish(next.policy.clone());
    drop(slot);
    drop(old);
}

async fn reloads(
    mut signal: Signal,
    paths: Paths,
    active: Active,
    initial: Prepared,
    control: Arc<Control>,
    mut edits: mpsc::Receiver<control::Edit>,
) {
    let mut retired = Weak::<Resolver>::new();
    let mut startup_refresh = initial.startup_refresh;
    let mut current = Arc::new(initial);
    let mut last_refresh = tokio::time::Instant::now();
    let mut expire = tokio::time::interval(Duration::from_secs(30));
    expire.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        // At most one extra generation, even during slow outstanding upstream requests.
        while retired.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Serve verified cached lists while the first check runs, even if it fails.
        let startup = std::mem::take(&mut startup_refresh);
        let sighup = !startup
            && tokio::select! {
                _ = expire.tick(), if current.policy.history.is_some() => {
                    if let Some(history) = &current.policy.history {
                        history.expire();
                    }
                    continue;
                }
                event = signal.recv() => if event.is_some() { true } else { return },
                _ = tokio::time::sleep_until(last_refresh + current.interval.unwrap_or_default()), if current.interval.is_some() => false,
                Some(edit) = edits.recv() => {
                    if !edit.result.is_closed() {
                        let refresh = matches!(edit.operation, api::Operation::Refresh);
                        let result = manage::execute(edit.operation, edit.body, &paths, &mut current, &active, &control, &mut retired).await;
                        if refresh && result.is_ok() {
                            last_refresh = tokio::time::Instant::now();
                        }
                        let _ = edit.result.send(result);
                    }
                    continue;
                }
            };
        let paths = paths.clone();
        let previous = current.clone();
        let reload = async {
            let mut next = tokio::task::spawn_blocking(move || {
                if sighup {
                    config::prepare(&paths, Some(&previous))
                } else {
                    previous.refresh(startup)
                }
            })
            .await??;
            if Arc::ptr_eq(&current.engine, &next.engine) {
                // Only the in-memory check times changed. Keep the warm DNS cache.
                current = Arc::new(next);
                return Ok(false);
            }
            let resolver = build_resolver(&next, &control.stats)
                .await
                .map_err(|e| Failure::context("resolver", e))?;
            next.commit().await?;
            publish(&active, &control, &mut retired, resolver, &next);
            current = Arc::new(next);
            Ok::<_, Error>(current.lists_changed)
        }
        .await;
        last_refresh = tokio::time::Instant::now();
        let trigger = if startup { "startup" } else { "scheduled" };
        match reload {
            Ok(_) if sighup => tracing::info!(target: "adwardo", event = "reloaded",
                trigger = "sighup", "Configuration reloaded"),
            Ok(changed) => logging::refreshed(trigger, changed),
            Err(e) if sighup => Failure::identify("reload", e.as_ref())
                .unwrap_or_else(|| Failure::new("configuration", "invalid_configuration"))
                .reload(),
            Err(e) => Failure::at("subscription", e.as_ref()).refresh(trigger),
        }
    }
}
