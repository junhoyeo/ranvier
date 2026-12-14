//! Ranvier execution worker.
//!
//! Reads newline delimited JSON-RPC requests from stdin and writes one response
//! per request to stdout. Diagnostics go to stderr so that stdout stays a clean
//! protocol channel. The worker exits 0 on `shutdown` or end of input.

use ranvier_core::json::Json;
use ranvier_core::rpc::{error_response, parse_request, Worker, ERROR_PARSE};
use ranvier_core::ReferenceExecutor;
use std::io::{self, BufRead, Write};

fn main() {
    let executor = ReferenceExecutor::default();
    let mut worker = Worker::new(executor);
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    let mut stderr = io::stderr();

    eprintln!("ranvier-worker {} protocol ready", ranvier_core::VERSION);

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                let _ = writeln!(stderr, "ranvier-worker: read error: {}", error);
                std::process::exit(1);
            }
        };
        if line
            .bytes()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            continue;
        }
        let request = match parse_request(&line) {
            Ok(request) => request,
            Err(detail) => {
                let response = error_response(Json::Null, ERROR_PARSE, "parse error", &detail);
                let _ = writeln!(stdout, "{}", response.encode());
                let _ = stdout.flush();
                continue;
            }
        };
        let response = match worker.handle(&request) {
            Some(response) => response,
            None => {
                let _ = stdout.flush();
                return;
            }
        };
        if writeln!(stdout, "{}", response.encode()).is_err() {
            return;
        }
        if stdout.flush().is_err() {
            return;
        }
    }
}
