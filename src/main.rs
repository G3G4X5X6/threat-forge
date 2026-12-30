use std::path::PathBuf;

use clap::{Parser, Subcommand};

use threat_forge::application;
use threat_forge::config::AppConfig;
use threat_forge::db;
use threat_forge::engines::rule::{builtin_rules, parse_rule};
use threat_forge::engines::{analyze_with_rules, validate};
use threat_forge::state::AppState;

#[derive(Parser)]
#[command(name = "threat-forge", about = "Threat Forge")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Server {
        #[arg(long, env = "THREAT_FORGE_BIND")]
        bind: Option<String>,
        #[arg(long, env = "THREAT_FORGE_HOME")]
        data_dir: Option<PathBuf>,
        #[arg(long, env = "DATABASE_URL")]
        database_url: Option<String>,
        #[arg(long)]
        dev: bool,
    },
    Migrate {
        #[arg(long, env = "THREAT_FORGE_HOME")]
        data_dir: Option<PathBuf>,
        #[arg(long, env = "DATABASE_URL")]
        database_url: Option<String>,
    },
    /// Probe a running server's /api/v1/health (used by container HEALTHCHECK).
    Health {
        #[arg(long, env = "THREAT_FORGE_BIND", default_value = "127.0.0.1:8080")]
        bind: String,
    },
    Validate {
        #[arg(long)]
        model: PathBuf,
    },
    Analyze {
        #[arg(long)]
        model: PathBuf,
    },
    Import {
        #[arg(long)]
        file: PathBuf,
    },
    Export {
        #[arg(long)]
        model: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// json, yaml, markdown, or html. PDF is deferred. Defaults from the output extension.
        #[arg(long)]
        format: Option<String>,
    },
    Report {
        #[arg(long)]
        model: PathBuf,
        #[arg(long, default_value = "technical")]
        kind: String,
    },
    /// `may this release ship?` for a canonical model file. Exit code 1 means blocked.
    Gate {
        #[arg(long)]
        model: PathBuf,
        /// Lowest band that blocks: info, low, medium, high, or critical.
        #[arg(long)]
        fail_on_level: Option<String>,
        /// Numeric final score that blocks, for a score without a band.
        #[arg(long)]
        fail_on_score: Option<i64>,
        /// Lowest finding severity that blocks.
        #[arg(long)]
        fail_on_severity: Option<String>,
        /// Require every control implementation to be verified or not applicable.
        /// Without the flag, the policy the file carries decides; pass
        /// `--require-controls-verified=false` to lift that requirement for this question.
        #[arg(
            long,
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = "true"
        )]
        require_controls_verified: Option<bool>,
        #[arg(long)]
        json: bool,
    },
    #[command(subcommand)]
    Rule(RuleCmd),
    Backup {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, env = "THREAT_FORGE_HOME")]
        data_dir: Option<PathBuf>,
    },
    Restore {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, env = "THREAT_FORGE_HOME")]
        data_dir: Option<PathBuf>,
    },
    Plugin {
        #[arg(long, default_value = "list")]
        action: String,
    },
    #[command(subcommand)]
    Attack(AttackCmd),
}

#[derive(Subcommand)]
enum AttackCmd {
    Extract {
        #[arg(long)]
        stix: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum RuleCmd {
    Test {
        #[arg(long)]
        path: Option<PathBuf>,
    },
    Simulate {
        #[arg(long)]
        model: PathBuf,
        #[arg(long)]
        rule: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "threat_forge=info,tower_http=info".into()),
        )
        .init();

    if let Err(err) = run().await {
        eprintln!("{err}");
        std::process::exit(3);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Server {
            bind,
            data_dir,
            database_url,
            dev,
        } => {
            let config = AppConfig::load(bind, data_dir, database_url, dev);
            let pool = db::connect(&config).await?;
            let state = AppState::new(pool, config.clone());
            application::spawn_workers(state.clone());
            let app = threat_forge::api::router(state);
            let listener = tokio::net::TcpListener::bind(&config.bind).await?;
            tracing::info!("listening on http://{}", config.bind);
            axum::serve(listener, app).await?;
        }
        Commands::Migrate {
            data_dir,
            database_url,
        } => {
            let config = AppConfig::load(None, data_dir, database_url, false);
            db::connect(&config).await?;
            println!("migrations applied");
        }
        Commands::Health { bind } => {
            health_check(&bind).await?;
        }
        Commands::Validate { model } => {
            let text = std::fs::read_to_string(&model)?;
            let (issues, _) = application::file_analyze(&text)?;
            for issue in &issues {
                println!("{} {}: {}", issue.level, issue.code, issue.message);
            }
            if threat_forge::engines::validation::has_errors(&issues) {
                std::process::exit(2);
            }
        }
        Commands::Analyze { model } => {
            let text = std::fs::read_to_string(&model)?;
            let (issues, hits) = application::file_analyze(&text)?;
            if threat_forge::engines::validation::has_errors(&issues) {
                for issue in issues {
                    eprintln!("{} {}: {}", issue.level, issue.code, issue.message);
                }
                std::process::exit(2);
            }
            for hit in &hits {
                println!("{} [{}] {}", hit.severity, hit.rule_id, hit.title);
            }
            if hits.is_empty() {
                std::process::exit(0);
            } else {
                std::process::exit(1);
            }
        }
        Commands::Import { file } => {
            let text = std::fs::read_to_string(&file)?;
            let (issues, _) = application::file_analyze(&text)?;
            if threat_forge::engines::validation::has_errors(&issues) {
                std::process::exit(2);
            }
            println!("canonical model parsed successfully");
        }
        Commands::Export { model, out, format } => {
            let text = std::fs::read_to_string(&model)?;
            let format = format.unwrap_or_else(|| export_format_from_path(&out));
            let body = application::file_export(&text, &format)?;
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(&out, body)?;
            println!("exported {format} {}", out.display());
        }
        Commands::Report { model, kind } => {
            let text = std::fs::read_to_string(&model)?;
            let body = application::file_report(&text, &kind)?;
            println!("{body}");
        }
        Commands::Gate {
            model,
            fail_on_level,
            fail_on_score,
            fail_on_severity,
            require_controls_verified,
            json,
        } => {
            let text = std::fs::read_to_string(&model)?;
            // A file exported from a stored model carries that model's release policy; start
            // from it, the way the API starts a query override from the stored policy.
            let mut policy = threat_forge::application::file_gate_policy(&text)?;
            if let Some(level) = fail_on_level {
                policy.fail_on_level = level;
            }
            if let Some(score) = fail_on_score {
                policy.fail_on_risk_score = Some(score);
            }
            if let Some(severity) = fail_on_severity {
                policy.fail_on_finding_severity = severity;
            }
            // A flag that was not passed is not an override: the file's own policy stays in
            // force, the way an absent API query parameter leaves the stored policy alone.
            if let Some(required) = require_controls_verified {
                policy.require_controls_verified = required;
            }
            let decision = match application::file_gate(&text, &policy) {
                Ok(decision) => decision,
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(2);
                }
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&decision)?);
            } else {
                println!("{}", decision.posture);
                for blocker in &decision.blockers {
                    println!(
                        "{} {}: {}",
                        blocker.code, blocker.subject_id, blocker.detail
                    );
                }
                if decision.allowed {
                    println!("release gate: allowed");
                } else {
                    println!("release gate: blocked");
                }
            }
            if !decision.allowed {
                std::process::exit(1);
            }
        }
        Commands::Rule(RuleCmd::Test { path }) => {
            let rules = if let Some(path) = path {
                let yaml = std::fs::read_to_string(path)?;
                vec![parse_rule(&yaml)?]
            } else {
                builtin_rules()
            };
            println!("{} rules parsed", rules.len());
        }
        Commands::Rule(RuleCmd::Simulate { model, rule }) => {
            let text = std::fs::read_to_string(model)?;
            let parsed = threat_forge::canonical::CanonicalModel::from_yaml(&text)
                .or_else(|_| threat_forge::canonical::CanonicalModel::from_json(&text))?;
            let issues = validate(&parsed);
            if threat_forge::engines::validation::has_errors(&issues) {
                std::process::exit(2);
            }
            let yaml = std::fs::read_to_string(rule)?;
            let def = parse_rule(&yaml)?;
            let hits = analyze_with_rules(&parsed, &[def]).map_err(|e| e.to_string())?;
            println!("{} hits (read-only simulation)", hits.len());
            for hit in hits {
                println!("{} {}", hit.rule_id, hit.title);
            }
        }
        Commands::Backup { out, data_dir } => {
            let config = AppConfig::load(None, data_dir, None, false);
            if config.is_postgres() {
                return Err(
                    "sqlite backup is not available when DATABASE_URL points at postgres; use pg_dump"
                        .into(),
                );
            }
            let src = config.data_dir.join("data").join("threat-forge.db");
            db::sqlite_backup(&src, &out).await?;
            println!(
                "backup written to {} (checksum {}.sha256)",
                out.display(),
                out.display()
            );
        }
        Commands::Restore { file, data_dir } => {
            let config = AppConfig::load(None, data_dir, None, false);
            if config.is_postgres() {
                return Err(
                    "sqlite restore is not available when DATABASE_URL points at postgres; use pg_restore"
                        .into(),
                );
            }
            config.ensure_dirs()?;
            let dest = config.data_dir.join("data").join("threat-forge.db");
            db::sqlite_restore_verified(&file, &dest).await?;
            println!("restored to {}", dest.display());
        }
        Commands::Plugin { action } => {
            let config = AppConfig::load(None, None, None, false);
            let plugins = threat_forge::plugin::installed(&config.data_dir.join("plugins"));
            println!("plugin runtime is deny-by-default ({action}); WASM execution deferred");
            for plugin in plugins {
                println!(
                    "{} {} {} caps={:?}",
                    plugin.id, plugin.name, plugin.version, plugin.capabilities
                );
            }
        }
        Commands::Attack(AttackCmd::Extract { stix, out }) => {
            let raw = std::fs::read_to_string(&stix)?;
            match threat_forge::engines::attack::extract_enterprise_stix(&raw) {
                Ok(catalog) => {
                    if let Some(parent) = out.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                    std::fs::write(&out, serde_json::to_string_pretty(&catalog)?)?;
                    let tactic_count = catalog
                        .items
                        .iter()
                        .filter(|item| item.kind == "tactic")
                        .count();
                    let technique_count = catalog.items.len() - tactic_count;
                    println!(
                        "spec_version={} tactics={} techniques={}",
                        catalog.spec_version, tactic_count, technique_count
                    );
                }
                Err(err) => {
                    eprintln!("{err}");
                    std::process::exit(2);
                }
            }
        }
    }
    Ok(())
}

async fn health_check(bind: &str) -> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = if bind.starts_with("0.0.0.0:") {
        format!("127.0.0.1:{}", bind.trim_start_matches("0.0.0.0:"))
    } else {
        bind.to_string()
    };
    let mut stream = tokio::net::TcpStream::connect(&addr).await?;
    let host = addr.split(':').next().unwrap_or("127.0.0.1");
    let req = format!("GET /api/v1/health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut buf = vec![0u8; 1024];
    let n = stream.read(&mut buf).await?;
    let response = String::from_utf8_lossy(&buf[..n]);
    if response.contains("200") || response.contains("ok") || response.contains("\"status\"") {
        println!("ok");
        Ok(())
    } else {
        Err(format!("health check failed: {response}").into())
    }
}

fn export_format_from_path(path: &std::path::Path) -> String {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "json" => "json".into(),
        "md" | "markdown" => "markdown".into(),
        "html" | "htm" => "html".into(),
        "pdf" => "pdf".into(),
        _ => "yaml".into(),
    }
}
