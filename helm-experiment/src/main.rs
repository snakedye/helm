fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Err(err) = helm_experiment::run_cli(&args) {
        eprintln!("helm-experiment error: {err}");
        std::process::exit(1);
    }
}
