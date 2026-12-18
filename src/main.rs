use qurm::cli;
use qurm::types::Command;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut verb = String::new();
    let mut service: Option<String> = None;
    let mut root = std::env::current_dir().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--root" | "-C" => { i += 1; if i < args.len() { root = args[i].clone(); } }
            s if s.starts_with("--root=") => root = s["--root=".len()..].to_string(),
            s if !s.starts_with('-') => {
                if verb.is_empty() { verb = s.to_string(); }
                else if service.is_none() { service = Some(s.to_string()); }
            }
            other => { eprintln!("qurm: unknown option {other}\nusage: qurm <init|plan|up|down|status|inspect|explain> [service] [--root DIR] [--json]"); std::process::exit(2); }
        }
        i += 1;
    }
    if verb.is_empty() {
        eprintln!("usage: qurm <init|plan|up|down|status|inspect|explain> [service] [--root DIR] [--json]");
        std::process::exit(2);
    }
    let cmd = Command { verb, root, service, json };
    std::process::exit(cli::run(cmd));
}
