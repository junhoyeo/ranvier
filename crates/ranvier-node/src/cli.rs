//! Command line surface.
//!
//! ```text
//! ranvier-node execute     --backend NAME --state FILE --input FILE [--mode NAME] [--workers N]
//! ranvier-node coordinator --data DIR --listen 127.0.0.1:8091
//! ranvier-node miner       --data DIR --listen 127.0.0.1:8090 [--mode MODE]
//! ranvier-node validator   --miner URL --rounds 3 --size 8 [--subtensor-rpc offline]
//! ranvier-node benchmark   --backend aptos --state PARENT.bcs --input BATCH.bcs [--workers N] [--rounds N] [--warmup N]
//! ranvier-node benchmark   --rounds 2 --size 16 --output DIR
//! ```
//!
//! Every command prints one JSON document to stdout, which keeps the node usable
//! from a script and keeps the log free for diagnostics. Diagnostics go to stderr.

use crate::archive::Archive;
use crate::benchmark::{Benchmark, BenchmarkConfig};
use crate::coordinator::{Coordinator, CoordinatorConfig};
use crate::error::{Error, Result};
#[cfg(feature = "aptos-backend")]
use crate::execution::{
    aptos::{AptosBatch, AptosParent, NativeInProcessBackend},
    ExecutionBackend,
};
use crate::execution::{execute_reference, reference_backend, NativeProfile};
use crate::keys::{Hotkey, Scheme};
use crate::miner::Miner;
use crate::transport::{
    CoordinatorHttpServer, CoordinatorService, MinerService, SignedHttpClient, SignedHttpServer,
};
use crate::validator::{
    CheckpointPublisher, ReplayMode, Validator, DEFAULT_DEADLINE_MS, DEFAULT_TAU_MS,
};
use crate::workload::{WorkloadGenerator, PROFILES};
use ranvier_core::executor::Mode;
use ranvier_core::json::{self, Json};
use ranvier_core::models::ZERO_DIGEST;
use ranvier_core::state;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub const USAGE: &str = "\
ranvier-node <command> [flags]

commands
  execute       execute one batch locally with an explicit backend
  coordinator   order batches, keep the canonical head, serve the submit endpoint
  miner         execute batches and serve signed receipts
  validator     replay, score, and archive checkpoints locally for a miner
  benchmark     compare reference roles or time paired serial and parallel native executions

flags
  --data DIR             archive root (default: ./data)
  --listen ADDR          address to bind (default: 127.0.0.1:8090 miner, 127.0.0.1:8091 coordinator)
  --hotkey-seed HEX      32 byte hex seed for the node hotkey
  --scheme NAME          ed25519 or sr25519 (default: ed25519)
  --backend NAME         execute and benchmark: reference, aptos (legacy AptosCoin), or ranvier (local test TaoCoin); native profiles require aptos-backend; other roles: reference
  --state FILE           execute or native benchmark: parent snapshot; coordinator: genesis state JSON
  --input FILE           reference manifest JSON or signed native batch (native benchmark: signed batch)
  --mode NAME            sequential_only, parallel_only, or both_comparison
  --miner URL            miner endpoint for validator requests
  --callers HEXLIST      comma separated caller public keys the miner accepts
  --rounds N             validator or benchmark rounds (default: 1; native benchmark: 5)
  --warmup N             unmeasured native benchmark pairs (default: 1)
  --size N               transactions per batch (default: 8)
  --profiles LIST        comma separated workload profiles
  --seed VALUE           decimal or 64 character hex seed
  --netuid N             subnet id used for commitments (default: 1)
  --tau-ms N             latency constant (default: 250)
  --deadline-ms N        deadline in milliseconds (default: 2000)
  --subtensor-rpc MODE   offline means local archival only; live submissions are unsupported
  --output DIR           report directory for benchmark (default: benchmark)
  --replay MODE          serial or parallel (default: serial)
  --workers N            worker threads for native execution or parallel replay (default: available)
  --caller-seed HEX      hotkey seed the validator uses to sign its requests
  --no-hint              miner stops publishing execution hints
  --epoch N              network epoch (default: 0)
  --network NAME         network domain (default: ranvier-testnet)
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Backend {
    Reference,
    Native(NativeProfile),
}

/// A parsed command line. `--flag value` pairs and bare `--flag` switches both
/// work. `execute` and the native benchmark reject unknown keys before reading files.
#[derive(Debug, Default, Clone)]
pub struct Arguments {
    values: BTreeMap<String, String>,
    switches: BTreeSet<String>,
    positional: Vec<String>,
}

impl Arguments {
    pub fn parse(raw: &[String]) -> Result<Self> {
        let mut arguments = Self::default();
        let mut index = 0;
        while index < raw.len() {
            let token = &raw[index];
            if let Some(name) = token.strip_prefix("--") {
                let (name, inline) = match name.split_once('=') {
                    Some((name, value)) => (name.to_string(), Some(value.to_string())),
                    None => (name.to_string(), None),
                };
                if arguments.values.contains_key(&name) || arguments.switch(&name) {
                    return Err(Error::validation(format!("duplicate flag --{name}")));
                }
                match inline {
                    Some(value) => {
                        arguments.values.insert(name, value);
                    }
                    None => {
                        let next = raw.get(index + 1);
                        match next {
                            Some(value) if !value.starts_with("--") => {
                                arguments.values.insert(name, value.clone());
                                index += 1;
                            }
                            _ => {
                                arguments.switches.insert(name);
                            }
                        }
                    }
                }
            } else if token == "-h" {
                arguments.switches.insert("help".to_string());
            } else {
                arguments.positional.push(token.clone());
            }
            index += 1;
        }
        Ok(arguments)
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(|value| value.as_str())
    }

    pub fn switch(&self, name: &str) -> bool {
        self.switches.contains(name)
    }

    pub fn int(&self, name: &str, default: i64) -> Result<i64> {
        match self.value(name) {
            Some(value) => value
                .parse::<i64>()
                .map_err(|_| Error::validation(format!("--{}: expected an integer", name))),
            None => Ok(default),
        }
    }

    pub fn usize(&self, name: &str, default: usize) -> Result<usize> {
        match self.value(name) {
            Some(value) => value
                .parse::<usize>()
                .map_err(|_| Error::validation(format!("--{}: expected a positive integer", name))),
            None => Ok(default),
        }
    }

    fn required(&self, name: &str) -> Result<&str> {
        self.value(name)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| Error::validation(format!("--{name} requires a value")))
    }

    fn backend(&self) -> Result<Option<Backend>> {
        if self.switch("backend") {
            return Err(Error::validation("--backend requires a value"));
        }
        match self.value("backend") {
            None => Ok(None),
            Some("reference") => Ok(Some(Backend::Reference)),
            Some("aptos") => Ok(Some(Backend::Native(NativeProfile::Aptos))),
            Some("ranvier") => Ok(Some(Backend::Native(NativeProfile::Ranvier))),
            Some(value) => Err(Error::validation(format!(
                "--backend: expected reference, aptos or ranvier, received {value:?}"
            ))),
        }
    }

    fn require_reference_role(&self) -> Result<()> {
        if matches!(self.backend()?, Some(Backend::Native(_))) {
            return Err(Error::validation(
                "--backend: this command supports only reference",
            ));
        }
        Ok(())
    }

    fn validate_options(&self, command: &str, allowed: &[&str]) -> Result<()> {
        for name in self.values.keys().chain(&self.switches) {
            if !allowed.contains(&name.as_str()) {
                return Err(Error::validation(format!(
                    "{command}: unknown flag --{name}"
                )));
            }
            self.required(name)?;
        }
        if let Some(arg) = self.positional.first() {
            return Err(Error::validation(format!(
                "{command}: unexpected argument {arg:?}"
            )));
        }
        Ok(())
    }

    fn workers(&self) -> Result<usize> {
        self.usize(
            "workers",
            std::thread::available_parallelism().map_or(1, |n| n.get()),
        )
    }

    fn list(&self, name: &str) -> Vec<String> {
        self.value(name)
            .map(|value| {
                value
                    .split(',')
                    .map(|item| item.trim().to_string())
                    .filter(|item| !item.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn data_root(arguments: &Arguments) -> PathBuf {
    PathBuf::from(arguments.value("data").unwrap_or("data"))
}

fn scheme(arguments: &Arguments) -> Result<Scheme> {
    match arguments.value("scheme").unwrap_or("ed25519") {
        "ed25519" => Ok(Scheme::Ed25519),
        "sr25519" => Ok(Scheme::Sr25519),
        other => Err(Error::validation(format!(
            "--scheme: expected ed25519 or sr25519, received {}",
            other
        ))),
    }
}

fn hotkey(arguments: &Arguments) -> Result<Hotkey> {
    let scheme = scheme(arguments)?;
    match arguments.value("hotkey-seed") {
        Some(seed) => Hotkey::from_seed_hex(scheme, seed).map_err(Error::from),
        None => Ok(Hotkey::generate(scheme)),
    }
}

fn mode(arguments: &Arguments) -> Result<Mode> {
    let value = arguments.value("mode").unwrap_or("sequential_only");
    Mode::parse(value).ok_or_else(|| {
        Error::validation(format!(
            "--mode: expected sequential_only, parallel_only, or both_comparison, received {}",
            value
        ))
    })
}

fn replay_mode(arguments: &Arguments) -> Result<ReplayMode> {
    match arguments.value("replay").unwrap_or("serial") {
        "serial" => Ok(ReplayMode::Serial),
        "parallel" => {
            let workers = arguments.usize("workers", 0)?;
            Ok(ReplayMode::Parallel {
                workers: if workers == 0 {
                    std::thread::available_parallelism()
                        .map(|value| value.get())
                        .unwrap_or(1)
                } else {
                    workers
                },
            })
        }
        other => Err(Error::validation(format!(
            "--replay: expected serial or parallel, received {}",
            other
        ))),
    }
}

fn listen(arguments: &Arguments, default: &str) -> Result<SocketAddr> {
    let value = arguments.value("listen").unwrap_or(default);
    value
        .parse::<SocketAddr>()
        .map_err(|_| Error::validation(format!("--listen: cannot parse {}", value)))
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn genesis_state(arguments: &Arguments) -> Result<Json> {
    match arguments.value("state") {
        Some(path) => {
            let text = std::fs::read_to_string(path)?;
            let value = json::parse(&text)?;
            if value.as_object().is_none() {
                return Err(Error::validation("--state: expected a JSON object"));
            }
            Ok(value)
        }
        None => Ok(state::empty_state()),
    }
}

fn validate_subtensor_endpoint(arguments: &Arguments) -> Result<()> {
    if arguments.switch("subtensor-rpc")
        || arguments.value("subtensor-rpc").unwrap_or("offline") != "offline"
    {
        return Err(Error::subtensor(
            "live Subtensor submission is unsupported; only --subtensor-rpc offline is available",
        ));
    }
    Ok(())
}

fn print_json(value: &Json) {
    println!("{}", value.encode());
}

// -- commands ---------------------------------------------------------------

#[cfg(not(feature = "aptos-backend"))]
fn native_feature_required(profile: NativeProfile) -> Error {
    let name = match profile {
        NativeProfile::Aptos => "aptos",
        NativeProfile::Ranvier => "ranvier",
    };
    Error::validation(format!(
        "--backend {name} requires a build with the aptos-backend feature"
    ))
}

fn execute_command(arguments: Arguments) -> Result<()> {
    arguments.validate_options("execute", &["backend", "state", "input", "mode", "workers"])?;
    let backend = arguments
        .backend()?
        .ok_or_else(|| Error::validation("execute requires --backend"))?;
    let mode = mode(&arguments)?;
    let workers = arguments.workers()?;
    if workers == 0 {
        return Err(Error::validation("--workers must be positive"));
    }
    let state = arguments.required("state")?;
    let input = arguments.required("input")?;
    let result = match backend {
        Backend::Reference => execute_reference(
            &std::fs::read_to_string(state)?,
            &std::fs::read_to_string(input)?,
            mode,
        )?,
        #[cfg(feature = "aptos-backend")]
        Backend::Native(profile) => NativeInProcessBackend { profile, workers }.execute(
            &AptosBatch(std::fs::read(input)?),
            &AptosParent(std::fs::read(state)?),
            mode,
        )?,
        #[cfg(not(feature = "aptos-backend"))]
        Backend::Native(profile) => return Err(native_feature_required(profile)),
    };
    println!("{result}");
    Ok(())
}

pub async fn coordinator_command(arguments: Arguments) -> Result<()> {
    arguments.require_reference_role()?;
    if arguments.value("miner").is_some() || arguments.switch("miner") {
        return Err(Error::validation(
            "coordinator: --miner is unsupported; remote execution receipts are not commits",
        ));
    }
    let root = data_root(&arguments);
    let archive = Arc::new(Archive::open(&root)?);
    let hotkey = hotkey(&arguments)?;
    let config = CoordinatorConfig {
        network_domain: arguments
            .value("network")
            .unwrap_or("ranvier-testnet")
            .to_string(),
        epoch: arguments.int("epoch", 0)?,
        mode: mode(&arguments)?,
        ..CoordinatorConfig::default()
    };
    let coordinator = Arc::new(Coordinator::new(
        archive.clone(),
        reference_backend(),
        config,
    ));
    let genesis = genesis_state(&arguments)?;
    let head = coordinator.initialize(&genesis)?;

    let service = CoordinatorService::new(coordinator.clone());
    let address = listen(&arguments, "127.0.0.1:8091")?;
    let server = CoordinatorHttpServer::start(Arc::new(service), address).await?;

    let mut map = BTreeMap::new();
    map.insert("role".to_string(), Json::Str("coordinator".to_string()));
    map.insert("listen".to_string(), Json::Str(server.url()));
    map.insert("data".to_string(), Json::Str(root.display().to_string()));
    map.insert("head".to_string(), head.to_json());
    map.insert("identity".to_string(), coordinator.identity(&hotkey));
    print_json(&Json::Object(map));
    eprintln!("ranvier-node: coordinator listening on {}", server.url());

    let _ = tokio::signal::ctrl_c().await;
    server.shutdown().await;
    Ok(())
}

pub async fn miner_command(arguments: Arguments) -> Result<()> {
    arguments.require_reference_role()?;
    let root = data_root(&arguments);
    let archive = Arc::new(Archive::open(&root)?);
    let hotkey = hotkey(&arguments)?;
    let mut miner = Miner::new(
        archive.clone(),
        reference_backend(),
        hotkey.clone(),
        mode(&arguments)?,
    );
    if arguments.switch("no-hint") {
        miner = miner.with_hints(false);
    }
    let miner = Arc::new(miner);
    let callers = arguments.list("callers");
    let service = Arc::new(MinerService::new(miner.clone()).with_callers(callers));
    let address = listen(&arguments, "127.0.0.1:8090")?;
    let server = SignedHttpServer::start(service, address).await?;

    let mut map = BTreeMap::new();
    map.insert("role".to_string(), Json::Str("miner".to_string()));
    map.insert("listen".to_string(), Json::Str(server.url()));
    map.insert("data".to_string(), Json::Str(root.display().to_string()));
    map.insert("hotkey".to_string(), Json::Str(hotkey.public_key_hex()));
    map.insert("ss58".to_string(), Json::Str(hotkey.ss58_address()));
    map.insert(
        "scheme".to_string(),
        Json::Str(hotkey.scheme_name().to_string()),
    );
    map.insert(
        "mode".to_string(),
        Json::Str(miner.mode().as_str().to_string()),
    );
    map.insert("hints".to_string(), Json::Bool(miner.hints_enabled()));
    print_json(&Json::Object(map));
    eprintln!("ranvier-node: miner listening on {}", server.url());

    let _ = tokio::signal::ctrl_c().await;
    server.shutdown().await;
    Ok(())
}

pub async fn validator_command(arguments: Arguments) -> Result<()> {
    arguments.require_reference_role()?;
    validate_subtensor_endpoint(&arguments)?;
    let root = data_root(&arguments);
    let archive = Arc::new(Archive::open(&root)?);
    let validator_hotkey = hotkey(&arguments)?;
    let netuid = arguments.int("netuid", 1)? as u16;
    let tau_ms = arguments.int("tau-ms", DEFAULT_TAU_MS)?;
    let deadline_ms = arguments.int("deadline-ms", DEFAULT_DEADLINE_MS)?;
    let rounds = arguments.usize("rounds", 1)?;
    let size = arguments.usize("size", 8)?;
    let profiles = {
        let requested = arguments.list("profiles");
        if requested.is_empty() {
            PROFILES
                .iter()
                .map(|profile| profile.to_string())
                .collect::<Vec<_>>()
        } else {
            requested
        }
    };
    let seed_value = arguments.value("seed").map(|value| value.to_string());
    let mut seed = match &seed_value {
        Some(value) => WorkloadGenerator::parse_seed(value)?,
        None => 7,
    };
    let miner_url = arguments.value("miner").map(|value| value.to_string());
    let coordinator = Arc::new(Coordinator::new(
        archive.clone(),
        reference_backend(),
        CoordinatorConfig::default(),
    ));
    let validator = Validator::new(
        Some(archive.clone()),
        reference_backend(),
        tau_ms,
        deadline_ms,
        validator_hotkey.ss58_address(),
    );

    let mut scores = Vec::new();
    let mut accepted = 0usize;
    let mut rounds_report = Vec::new();

    for round in 0..rounds {
        let rotated =
            WorkloadGenerator::rotate_seed(&seed.to_string(), round as i64 + 1, &"00".repeat(32));
        seed = WorkloadGenerator::parse_seed(&rotated)?;
        for profile in &profiles {
            let workload = WorkloadGenerator::new(seed).build(profile, size)?;
            coordinator.initialize(&workload.state)?;
            let manifest = coordinator.compile_manifest(
                &workload.transactions,
                round as i64 + 1,
                &"ab".repeat(32),
                1_800_000_000 + (round * 1000 + profile.len()) as i64,
                round as i64,
                Some(&workload.parent_state_root),
            )?;

            // The validator times the exchange itself. The latency field inside
            // the signed receipt is a miner claim and never reaches the score.
            let exchange_started = std::time::Instant::now();
            let signed = match &miner_url {
                Some(url) => {
                    let mut client = SignedHttpClient::new(url.clone());
                    if let Some(seed) = arguments.value("caller-seed") {
                        client = client.with_caller(Arc::new(Hotkey::from_seed_hex(
                            scheme(&arguments)?,
                            seed,
                        )?));
                    }
                    client
                        .execute_with_retry(&manifest, Some(&workload.state), 3)
                        .await?
                }
                None => {
                    let local = Miner::new(
                        archive.clone(),
                        reference_backend(),
                        Hotkey::from_seed(Scheme::Ed25519, [11u8; 32])?,
                        Mode::SequentialOnly,
                    );
                    local.execute_batch(&manifest, &workload.state)?
                }
            };
            let measured_ms = exchange_started.elapsed().as_millis() as i64;
            let score = validator.evaluate_with(
                &signed,
                &manifest,
                profile,
                measured_ms,
                Some(&workload.state),
                replay_mode(&arguments)?,
            )?;
            if score.outcome.accepted {
                accepted += 1;
            }
            let mut entry = score.to_json();
            if let Some(object) = entry.as_object_mut() {
                object.insert("round".to_string(), Json::Int(round as i64));
            }
            rounds_report.push(entry);
            scores.push(score);
        }
    }

    let parent = ZERO_DIGEST.to_string();
    let publisher =
        CheckpointPublisher::new(archive.clone(), netuid, validator_hotkey.ss58_address());
    let checkpoint = publisher.persist(&scores, rounds as i64, rounds as i64, &parent)?;

    let mut map = BTreeMap::new();
    map.insert("role".to_string(), Json::Str("validator".to_string()));
    map.insert("rounds".to_string(), Json::Int(rounds as i64));
    map.insert("accepted".to_string(), Json::Int(accepted as i64));
    map.insert(
        "batches".to_string(),
        Json::Int((rounds * profiles.len()) as i64),
    );
    map.insert("scores".to_string(), Json::Array(rounds_report));
    map.insert("checkpoint".to_string(), Json::Str(checkpoint.digest()));
    map.insert(
        "checkpoint_entries".to_string(),
        Json::Int(checkpoint.entries.len() as i64),
    );
    map.insert(
        "commitment".to_string(),
        Json::Str(ranvier_core::sha256::hex(&checkpoint.commitment_bytes())),
    );
    map.insert(
        "checkpoint_status".to_string(),
        Json::Str("archived_locally".to_string()),
    );
    print_json(&Json::Object(map));
    Ok(())
}

fn native_benchmark(arguments: &Arguments, profile: NativeProfile) -> Result<()> {
    arguments.validate_options(
        "native benchmark",
        &["backend", "state", "input", "workers", "rounds", "warmup"],
    )?;
    let state = arguments.required("state")?;
    let input = arguments.required("input")?;
    let workers = arguments.workers()?;
    let rounds = arguments.usize("rounds", 5)?;
    let warmup = arguments.usize("warmup", 1)?;
    if workers < 2 {
        return Err(Error::validation(
            "native benchmark: --workers must be at least 2",
        ));
    }
    if rounds == 0 {
        return Err(Error::validation(
            "native benchmark: --rounds must be positive",
        ));
    }
    #[cfg(feature = "aptos-backend")]
    {
        let result = NativeInProcessBackend { workers, profile }.benchmark(
            &AptosBatch(std::fs::read(input)?),
            &AptosParent(std::fs::read(state)?),
            rounds,
            warmup,
        )?;
        println!("{result}");
        Ok(())
    }
    #[cfg(not(feature = "aptos-backend"))]
    {
        let _ = (state, input, warmup);
        Err(native_feature_required(profile))
    }
}

pub async fn benchmark_command(arguments: Arguments) -> Result<()> {
    if let Some(Backend::Native(profile)) = arguments.backend()? {
        return native_benchmark(&arguments, profile);
    }
    let profiles = {
        let requested = arguments.list("profiles");
        if requested.is_empty() {
            PROFILES
                .iter()
                .map(|profile| profile.to_string())
                .collect::<Vec<_>>()
        } else {
            requested
        }
    };
    for profile in &profiles {
        if !PROFILES.contains(&profile.as_str()) {
            return Err(Error::validation(format!(
                "--profiles: unknown profile {}, expected one of {:?}",
                profile, PROFILES
            )));
        }
    }
    let seed = match arguments.value("seed") {
        Some(value) => WorkloadGenerator::parse_seed(value)?,
        None => 7,
    };
    let config = BenchmarkConfig {
        profiles,
        size: arguments.usize("size", 8)?,
        rounds: arguments.usize("rounds", 1)?,
        seed,
        tau_ms: arguments.int("tau-ms", DEFAULT_TAU_MS)?,
        deadline_ms: arguments.int("deadline-ms", DEFAULT_DEADLINE_MS)?,
        netuid: arguments.int("netuid", 1)? as u16,
        mode: mode(&arguments)?,
        workers: match arguments.usize("workers", 0)? {
            0 => std::thread::available_parallelism()
                .map(|value| value.get())
                .unwrap_or(1),
            workers => workers,
        },
    };
    let root = arguments
        .value("data")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join(format!("ranvier-benchmark-{}", unix_now())));
    let report = Benchmark::new(config, &root).run()?;
    let output = arguments.value("output").unwrap_or("benchmark");
    let (json_path, markdown_path) = report.write(output)?;

    let mut map = BTreeMap::new();
    map.insert(
        "intervals".to_string(),
        Json::Object(report.interval_summary()),
    );
    map.insert(
        "accepted_batches".to_string(),
        Json::Int(report.accepted_batches() as i64),
    );
    map.insert(
        "total_batches".to_string(),
        Json::Int(report.batches.len() as i64),
    );
    let mut throughput = BTreeMap::new();
    for (key, value) in report.throughput() {
        throughput.insert(key, Json::Str(format!("{:.2}", value)));
    }
    map.insert("throughput".to_string(), Json::Object(throughput));
    map.insert(
        "json_report".to_string(),
        Json::Str(json_path.display().to_string()),
    );
    map.insert(
        "markdown_report".to_string(),
        Json::Str(markdown_path.display().to_string()),
    );
    print_json(&Json::Object(map));
    Ok(())
}

/// Run one command. Returns the process exit code.
pub async fn run(argv: &[String]) -> i32 {
    let Some(command) = argv.first() else {
        eprintln!("{}", USAGE);
        return 2;
    };
    if command == "--help" || command == "-h" || command == "help" {
        print!("{}", USAGE);
        return 0;
    }
    let arguments = match Arguments::parse(&argv[1..]) {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("ranvier-node: {}", error);
            return 2;
        }
    };
    let strict_options = command == "execute"
        || (command == "benchmark"
            && matches!(arguments.value("backend"), Some("aptos" | "ranvier")));
    if arguments.switch("help") && (argv.len() == 2 || !strict_options) {
        print!("{}", USAGE);
        return 0;
    }
    let outcome = match command.as_str() {
        "execute" => execute_command(arguments),
        "coordinator" => coordinator_command(arguments).await,
        "miner" => miner_command(arguments).await,
        "validator" => validator_command(arguments).await,
        "benchmark" => benchmark_command(arguments).await,
        other => {
            eprintln!("ranvier-node: unknown command {}", other);
            eprintln!("{}", USAGE);
            return 2;
        }
    };
    match outcome {
        Ok(()) => 0,
        Err(error) => {
            let mut map = BTreeMap::new();
            map.insert(
                "error".to_string(),
                Json::Str(error.kind.as_str().to_string()),
            );
            map.insert("message".to_string(), Json::Str(error.message.clone()));
            eprintln!("ranvier-node: {}", Json::Object(map).encode());
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coordinator::TransactionSpec;

    fn arguments(raw: &[&str]) -> Arguments {
        Arguments::parse(
            &raw.iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    #[test]
    fn flags_and_values_are_separated() {
        let parsed = arguments(&["--data", "x", "--rounds", "3", "--help"]);
        assert_eq!(parsed.value("data"), Some("x"));
        assert_eq!(parsed.int("rounds", 1).unwrap(), 3);
        assert!(parsed.switch("help"));
        assert_eq!(parsed.int("size", 8).unwrap(), 8);
    }

    #[test]
    fn inline_values_and_lists_work() {
        let parsed = arguments(&["--profiles=a,b", "--seed=7"]);
        assert_eq!(parsed.list("profiles"), vec!["a", "b"]);
        assert_eq!(parsed.value("seed"), Some("7"));
    }

    #[test]
    fn live_subtensor_endpoints_are_refused() {
        for args in [&[][..], &["--subtensor-rpc", "offline"]] {
            assert!(validate_subtensor_endpoint(&arguments(args)).is_ok());
        }
        for args in [
            &["--subtensor-rpc"][..],
            &["--subtensor-rpc", "http://127.0.0.1:9944"],
        ] {
            assert!(validate_subtensor_endpoint(&arguments(args)).is_err());
        }
    }

    #[test]
    fn a_bad_integer_is_rejected() {
        let parsed = arguments(&["--rounds", "many"]);
        assert!(parsed.int("rounds", 1).is_err());
    }

    #[test]
    fn schemes_and_modes_are_strict() {
        let parsed = arguments(&["--scheme", "ecdsa"]);
        assert!(scheme(&parsed).is_err());
        let parsed = arguments(&["--mode", "fast"]);
        assert!(mode(&parsed).is_err());
        let parsed = arguments(&["--mode", "both_comparison"]);
        assert_eq!(mode(&parsed).unwrap(), Mode::BothComparison);
    }

    #[test]
    fn a_genesis_state_file_is_parsed() {
        let directory = tempfile::TempDir::new().unwrap();
        let path = directory.path().join("state.json");
        std::fs::write(
            &path,
            "{\"accounts\":{},\"capabilities\":{},\"objects\":{},\"sequences\":{}}",
        )
        .unwrap();
        let parsed = arguments(&["--state", path.to_str().unwrap()]);
        let value = genesis_state(&parsed).unwrap();
        assert!(value.get("accounts").is_some());
    }

    #[tokio::test]
    async fn coordinator_rejects_remote_miner_before_creating_an_archive() {
        let directory = tempfile::TempDir::new().unwrap();
        let root = directory.path().join("archive");
        let args = arguments(&[
            "--data",
            root.to_str().unwrap(),
            "--miner",
            "http://127.0.0.1:8090",
        ]);
        let err = coordinator_command(args).await.unwrap_err();
        assert_eq!(err.kind, crate::error::ErrorKind::Validation);
        assert!(err.message.contains("--miner"));
        assert!(!root.exists());
    }

    #[test]
    fn the_default_hotkey_is_generated() {
        let parsed = arguments(&["--scheme", "sr25519"]);
        let hotkey = hotkey(&parsed).unwrap();
        assert_eq!(hotkey.scheme(), Scheme::Sr25519);
        assert_eq!(hotkey.public_key_hex().len(), 64);
    }

    #[test]
    fn the_usage_text_lists_every_command() {
        for command in ["execute", "coordinator", "miner", "validator", "benchmark"] {
            assert!(USAGE.contains(command));
        }
    }

    #[test]
    fn transaction_specs_are_read_positionally() {
        let value = json::parse("{\"sender\":\"a\",\"sequence_number\":0,\"payload\":{\"kind\":\"read\",\"key\":\"k\"}}").unwrap();
        let spec = TransactionSpec::from_json(&value, 0).unwrap();
        assert_eq!(spec.sender, "a");
    }
}
