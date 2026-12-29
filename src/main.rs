mod hook;

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::thread;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use nosecrets_core::{
    discover_repo_root, escape_glob, list_staged_files, load_ignore_file, normalize_path,
    parse_rules, Config, Detector, Filter, Finding, Report,
};

#[derive(Parser, Debug)]
#[command(name = "nosecrets", version, about = "Fast offline secret scanner")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan files or staged changes
    Scan(ScanArgs),
    /// Add an ignore entry to .nosecretsignore
    Ignore(IgnoreArgs),
    /// Run as a hook of a coding agent
    Hook(HookArgs),
}

#[derive(Parser, Debug)]
struct HookArgs {
    #[command(subcommand)]
    target: HookTarget,
}

#[derive(Subcommand, Debug)]
enum HookTarget {
    /// Claude Code PreToolUse hook: read the hook JSON from stdin and block `git commit` with secrets
    ClaudeCode,
}

#[derive(Parser, Debug)]
struct ScanArgs {
    /// Scan staged files
    #[arg(long, conflicts_with_all = ["tracked", "paths"])]
    staged: bool,
    /// Scan all Git-tracked files from the index
    #[arg(long, conflicts_with_all = ["staged", "paths"])]
    tracked: bool,
    /// Ask to ignore findings interactively
    #[arg(long)]
    interactive: bool,
    /// Show findings but always exit with code 0
    #[arg(long)]
    dry_run: bool,
    /// Output format
    #[arg(long, value_enum, default_value = "text")]
    format: OutputFormat,
    /// Load additional detection rules from a TOML file
    #[arg(long = "rules", value_name = "FILE")]
    rule_files: Vec<PathBuf>,
    /// Files or directories to scan
    paths: Vec<PathBuf>,
}

#[derive(Parser, Debug)]
struct IgnoreArgs {
    /// Fingerprint to ignore (nsi_...)
    fingerprint: String,
    /// Optional path glob to scope the ignore
    #[arg(long)]
    path: Option<PathBuf>,
    /// Override .nosecretsignore location
    #[arg(long)]
    file: Option<PathBuf>,
}

#[derive(ValueEnum, Debug, Clone, Copy)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

/// Exit code for a scan that could not be completed, as opposed to `1` for blocking findings.
const EXIT_ERROR: i32 = 2;

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Commands::Scan(args) => run_scan(args),
        Commands::Ignore(args) => run_ignore(args).map(|()| 0),
        Commands::Hook(args) => Ok(match args.target {
            HookTarget::ClaudeCode => hook::run_claude_code(),
        }),
    };
    match result {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("Error: {error:#}");
            std::process::exit(EXIT_ERROR);
        }
    }
}

fn run_scan(args: ScanArgs) -> Result<i32> {
    let cwd = std::env::current_dir().context("failed to read current dir")?;
    // Listing the staged files needs neither the repository root nor the detector, so Git does it
    // while both are prepared.
    let staged_files = args.staged.then(|| {
        let cwd = cwd.clone();
        thread::spawn(move || list_staged_files(&cwd))
    });
    let repo_root = discover_repo_root(&cwd)?;
    let root = repo_root.clone().unwrap_or_else(|| cwd.clone());

    let detector = build_detector(&root, &args.rule_files)?;

    let findings = if args.staged || args.tracked {
        let Some(repo_root) = repo_root else {
            return Err(anyhow::anyhow!(
                "--staged and --tracked require a git repository"
            ));
        };
        match staged_files {
            Some(listing) => {
                let files = listing.join().expect("listing thread does not panic")?;
                detector.scan_staged(&repo_root, files)?
            }
            None => detector.scan_tracked_files(&repo_root)?,
        }
    } else {
        let base = below_root(&root, &cwd);
        let paths: Vec<PathBuf> = args.paths.iter().map(|path| resolve(&base, path)).collect();
        let files = detector.collect_files(&root, &paths)?;
        detector.scan_files(&root, &files)?
    };
    let findings = if args.interactive {
        interactive_filter(&root, findings)?
    } else {
        findings
    };

    let report = Report::new(findings);
    match args.format {
        OutputFormat::Text => report.print_terminal()?,
        OutputFormat::Json => report.print_json()?,
        OutputFormat::Sarif => report.print_sarif()?,
    }
    let skipped = detector.skipped_large_files();
    if skipped > 0 {
        eprintln!("skipped {skipped} file(s) larger than the configured scan.max_file_size");
    }
    Ok(if args.dry_run { 0 } else { report.exit_code() })
}

/// Expresses the current directory below `root`, the form in which Git reports the repository
/// path. The two can differ in spelling, for example through symbolic links or on Windows.
fn below_root(root: &Path, cwd: &Path) -> PathBuf {
    if let (Ok(real_root), Ok(real_cwd)) = (fs::canonicalize(root), fs::canonicalize(cwd)) {
        if let Ok(relative) = real_cwd.strip_prefix(real_root) {
            return root.join(relative);
        }
    }
    cwd.to_path_buf()
}

/// Joins `path` to `base` and removes `.` and `..`, so that path filters see a clean path.
fn resolve(base: &Path, path: &Path) -> PathBuf {
    let mut resolved = PathBuf::new();
    for component in base.join(path).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            other => resolved.push(other),
        }
    }
    resolved
}

fn build_detector(root: &Path, rule_files: &[PathBuf]) -> Result<Detector> {
    let config = Config::load_from_dir(root)?;
    let entropy_config = config
        .as_ref()
        .map(|c| c.entropy.clone())
        .unwrap_or_default();
    let decode_config = config
        .as_ref()
        .map(|c| c.decode.clone())
        .unwrap_or_default();
    let ignore_entries = load_ignore_file(&root.join(".nosecretsignore"))?;
    let filter = Filter::from_config(config, ignore_entries)?;
    let mut extra_rules = Vec::new();
    for rule_file in rule_files {
        let path = if rule_file.is_absolute() {
            rule_file.clone()
        } else {
            root.join(rule_file)
        };
        let content = fs::read_to_string(&path)
            .with_context(|| format!("failed to read rules from {}", path.display()))?;
        extra_rules.extend(parse_rules(&content, &path.display().to_string())?);
    }
    Ok(
        Detector::with_builtin_rules(extra_rules, filter, entropy_config)?
            .with_decode(decode_config),
    )
}

fn run_ignore(args: IgnoreArgs) -> Result<()> {
    let cwd = std::env::current_dir().context("failed to read current dir")?;
    let root = discover_repo_root(&cwd)?.unwrap_or(cwd);
    let ignore_path = args.file.unwrap_or_else(|| root.join(".nosecretsignore"));
    // The fingerprint may already carry a glob, as in `nsi_…:src/**`.
    let fingerprint = args.fingerprint.split(':').next().unwrap_or_default();
    if !is_fingerprint(fingerprint) {
        return Err(anyhow::anyhow!(
            "{fingerprint:?} is not a fingerprint: expected nsi_ and twelve hex digits, as shown in the scan output"
        ));
    }
    let entry = if let Some(path) = args.path {
        let glob = normalize_path(&path);
        // The path of an existing file means that file, even if its name reads as a glob.
        let glob = if root.join(&path).is_file() {
            escape_glob(&glob)
        } else {
            glob
        };
        format!("{}:{glob}", args.fingerprint)
    } else {
        args.fingerprint
    };
    append_ignore(&ignore_path, &entry)?;
    println!("Added ignore entry to {}", ignore_path.display());
    Ok(())
}

fn interactive_filter(root: &Path, findings: Vec<Finding>) -> Result<Vec<Finding>> {
    if findings.is_empty() {
        return Ok(findings);
    }
    let ignore_path = root.join(".nosecretsignore");
    let mut remaining = Vec::new();
    for finding in findings {
        // On stderr, so that JSON and SARIF on stdout stay valid.
        eprintln!(
            "\n{}:{}:{} {} ({})",
            finding.path, finding.line, finding.column, finding.rule_name, finding.rule_id
        );
        eprintln!("Fingerprint: {}", finding.fingerprint);
        eprint!("Ignore this finding? [y/N] ");
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        let answer = input.trim().to_lowercase();
        if answer == "y" || answer == "yes" {
            let entry = format!("{}:{}", finding.fingerprint, escape_glob(&finding.path));
            append_ignore(&ignore_path, &entry)?;
        } else {
            remaining.push(finding);
        }
    }
    Ok(remaining)
}

fn is_fingerprint(value: &str) -> bool {
    value.strip_prefix("nsi_").is_some_and(|hash| {
        hash.len() == 12 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn append_ignore(path: &Path, entry: &str) -> Result<()> {
    // Without a final line break the new entry would become part of the last one.
    let separator = match fs::read(path) {
        Ok(content) if content.last().is_some_and(|byte| *byte != b'\n') => "\n",
        _ => "",
    };
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    writeln!(file, "{separator}{entry}")?;
    Ok(())
}
