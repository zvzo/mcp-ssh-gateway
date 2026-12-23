//! Binary entry point: delegates argument parsing and command execution to
//! the bin-local `cli` module so `main.rs` stays minimal.

mod cli;

#[tokio::main]
async fn main() {
    cli::run().await;
}
