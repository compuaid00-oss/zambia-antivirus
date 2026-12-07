use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use zav::{data_dir, default_paths, Action, Engine, Quarantine, WatchOptions};

#[derive(Parser)]
#[command(
    name = "zav",
    version,
    about = "Zambia Antivirus real-time protection for Windows and Linux"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Watch directories and stop threats as files appear.
    Watch {
        /// Directory or file to protect. Repeat for more than one.
        /// Defaults to Downloads, Desktop, Documents, and the temp directory.
        #[arg(long = "path")]
        paths: Vec<PathBuf>,
        /// Log matches but do not move or block files.
        #[arg(long)]
        report: bool,
        /// Do not block opens. Linux blocking needs root; Windows always quarantines on write.
        #[arg(long)]
        no_block: bool,
        /// Allow watching the root of a drive.
        #[arg(long)]
        allow_root: bool,
    },
    /// Scan a file or directory now.
    Scan {
        path: PathBuf,
        /// Log matches but do not quarantine.
        #[arg(long)]
        report: bool,
    },
    /// List, restore, or delete quarantined files.
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCmd,
    },
    /// Show the default real-time watch directories.
    Paths,
    /// Start protection at boot (systemd on Linux, Scheduled Task on Windows).
    Install {
        /// Install for every user. Needs an administrator shell.
        #[arg(long)]
        system: bool,
    },
}

#[derive(Subcommand)]
enum QuarantineCmd {
    List,
    Restore { id: String },
    Delete { id: String },
}

fn main() {
    if let Err(err) = run() {
        eprintln!("zav: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_target(false)
        .try_init();
    let cli = Cli::parse();
    match cli.command {
        Commands::Watch {
            paths,
            report,
            no_block,
            allow_root,
        } => cmd_watch(paths, report, no_block, allow_root),
        Commands::Scan { path, report } => cmd_scan(path, report),
        Commands::Quarantine { action } => cmd_quarantine(action),
        Commands::Paths => {
            println!("watch:");
            let paths = default_paths();
            if paths.is_empty() {
                println!("  (none — pass --path)");
            }
            for path in paths {
                println!("  {}", path.display());
            }
            println!("quarantine:\n  {}", data_dir().join("quarantine").display());
            println!("signatures:\n  {}", zav::signatures_path().display());
            Ok(())
        }
        Commands::Install { system } => install_os(system),
    }
}

fn cmd_watch(
    mut paths: Vec<PathBuf>,
    report: bool,
    no_block: bool,
    allow_root: bool,
) -> Result<()> {
    if paths.is_empty() {
        paths = default_paths();
    }
    if paths.is_empty() {
        bail!("no directories to watch; pass --path");
    }
    let mut engine = open_engine()?;
    println!(
        "Zambia Antivirus  {} signature(s)  quarantine {}",
        engine.signature_count(),
        engine.quarantine_dir().display()
    );
    for path in &paths {
        println!("protecting {}", path.display());
    }
    if report {
        println!("report only: files will not be moved");
    }
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        ctrlc::set_handler(move || {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            eprintln!("zav: stopping");
        })?;
    }
    let options = WatchOptions {
        paths,
        action: if report {
            Action::Report
        } else {
            Action::Quarantine
        },
        block: !no_block,
        allow_root,
        stop,
    };
    zav::watch(&mut engine, &options)
}

fn cmd_scan(path: PathBuf, report: bool) -> Result<()> {
    if !path.exists() {
        bail!("path does not exist: {}", path.display());
    }
    let mut engine = open_engine()?;
    let action = if report {
        Action::Report
    } else {
        Action::Quarantine
    };
    let report = engine.scan_tree(&path, action)?;
    for finding in &report.findings {
        let state = if finding.quarantined {
            "quarantined"
        } else {
            "found"
        };
        println!(
            "{state}\t{}\t{}\t{}",
            finding.verdict.signature_name,
            finding.verdict.sha256,
            finding.path.display()
        );
    }
    println!(
        "files {}  threats {}  errors {}",
        report.files, report.threats, report.errors
    );
    Ok(())
}

fn cmd_quarantine(action: QuarantineCmd) -> Result<()> {
    let mut engine = open_engine()?;
    match action {
        QuarantineCmd::List => {
            let records = engine.quarantine_list()?;
            if records.is_empty() {
                println!("quarantine is empty");
                return Ok(());
            }
            for record in records {
                println!(
                    "{}\t{}\t{}\t{}",
                    record.id, record.signature_name, record.quarantined_at, record.original_path
                );
            }
        }
        QuarantineCmd::Restore { id } => {
            let record = engine.restore(&id)?;
            println!("restored {} to {}", record.id, record.original_path);
        }
        QuarantineCmd::Delete { id } => {
            let record = engine.delete_quarantined(&id)?;
            println!("deleted {} ({})", record.id, record.original_path);
        }
    }
    Ok(())
}

fn open_engine() -> Result<Engine> {
    let dir = data_dir().join("quarantine");
    let quarantine = Quarantine::open(dir)?;
    Engine::new(quarantine)
}

#[cfg(target_os = "linux")]
fn install_os(system: bool) -> Result<()> {
    let exe = std::env::current_exe().context("find the zav binary")?;
    let exe = exe.canonicalize().unwrap_or(exe);
    let body = format!(
        "[Unit]\n\
Description=Zambia Antivirus real-time protection\n\
After={after}\n\
\n\
[Service]\n\
Type=simple\n\
ExecStart=\"{exe}\" watch\n\
Restart=on-failure\n\
RestartSec=3\n\
\n\
[Install]\n\
WantedBy={wanted}\n",
        after = if system {
            "local-fs.target"
        } else {
            "default.target"
        },
        exe = exe.display(),
        wanted = if system {
            "multi-user.target"
        } else {
            "default.target"
        },
    );
    if system {
        if !running_as_root() {
            bail!("system install needs root");
        }
        std::fs::create_dir_all("/etc/systemd/system")?;
        std::fs::write("/etc/systemd/system/zav.service", body)?;
        run_cmd(&["systemctl", "daemon-reload"])?;
        run_cmd(&["systemctl", "enable", "--now", "zav.service"])?;
        println!("system service zav.service is enabled");
    } else {
        let dir = systemd_user_dir()?;
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("zav.service"), body)?;
        run_cmd(&["systemctl", "--user", "daemon-reload"])?;
        run_cmd(&["systemctl", "--user", "enable", "--now", "zav.service"])?;
        println!("user service zav.service is enabled");
        println!("user mode quarantines on write. For open-blocking, reinstall with: sudo zav install --system");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn running_as_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(target_os = "linux")]
fn systemd_user_dir() -> Result<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("systemd/user"));
        }
    }
    let home = std::env::var("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".config/systemd/user"))
}

#[cfg(windows)]
fn install_os(system: bool) -> Result<()> {
    let exe = std::env::current_exe().context("find the zav binary")?;
    let level = if system { "HIGHEST" } else { "LIMITED" };
    let action = format!("\"{}\" watch", exe.display());
    let status = Command::new("schtasks")
        .args([
            "/Create",
            "/TN",
            "ZambiaAntivirus",
            "/SC",
            "ONLOGON",
            "/RL",
            level,
            "/TR",
            &action,
            "/F",
        ])
        .status()
        .context("run schtasks")?;
    if !status.success() {
        bail!("schtasks failed with {status}");
    }
    println!("scheduled task ZambiaAntivirus will run at logon");
    println!("Windows userspace protection quarantines a file just after it is written.");
    println!("Blocking a program before it starts needs a signed filesystem minifilter, which this version does not install.");
    Ok(())
}

#[cfg(not(any(target_os = "linux", windows)))]
fn install_os(_system: bool) -> Result<()> {
    bail!("install is implemented for Windows and Linux");
}

fn run_cmd(args: &[&str]) -> Result<()> {
    let status = Command::new(args[0])
        .args(&args[1..])
        .status()
        .with_context(|| format!("run {}", args[0]))?;
    if !status.success() {
        bail!("{} failed with {status}", args.join(" "));
    }
    Ok(())
}
