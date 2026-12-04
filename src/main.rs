
use clap::Parser;
use nikto_rust::cli::CliArgs;
use nikto_rust::scanner::Scanner;
use nikto_rust::tests::load_builtin_tests;
use nikto_rust::output::{format_json, format_plain, format_summary};
use std::fs;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = CliArgs::parse();
    
    // List tests
    if args.list {
        let tests = load_builtin_tests();
        for test in &tests {
            println!("[{}] {} | {} | {}", test.id, test.name, test.category, test.severity);
        }
        return Ok(());
    }
    
    // Get target
    let target = match &args.host {
        Some(h) => h.clone(),
        None => {
            println!("nikto-rust: web server vulnerability scanner");
            println!("Usage: nikto-rust -h <host> [options]");
            return Ok(());
        }
    };
    
    let url = args.build_url();
    
    if args.verbose {
        eprintln!("[*] Scanning: {}", url);
    }
    
    let scanner = Scanner::new(args.timeout, args.user_agent.as_deref(), args.follow);
    let findings = scanner.scan(&url).await?;
    
    // Output
    for f in &findings {
        if args.json {
            println!("{}", format_json(f));
        } else {
            println!("{}", format_plain(f));
        }
    }
    
    println!("{}", format_summary(&findings));
    
    if let Some(ref file) = args.output {
        let output: Vec<String> = findings.iter().map(|f| {
            if args.json { format_json(f) } else { format_plain(f) }
        }).collect();
        fs::write(file, output.join("\n") + "\n")?;
        if args.verbose {
            eprintln!("[+] Results saved to {}", file);
        }
    }
    
    Ok(())
}
