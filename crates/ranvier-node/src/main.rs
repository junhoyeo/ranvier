//! Entry point for the Ranvier node binary.
//!
//! All the work happens in [`ranvier_node::cli`]; this file only builds the
//! runtime and maps the result to an exit code.

#[tokio::main]
async fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let code = ranvier_node::cli::run(&arguments).await;
    if code != 0 {
        std::process::exit(code);
    }
}
