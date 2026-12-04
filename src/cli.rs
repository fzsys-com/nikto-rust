
use clap::Parser;

#[derive(Debug, Clone, Default, Parser)]
#[command(
    name = "nikto-rust",
    version,
    about = "Web server vulnerability scanner in Rust — port of Nikto"
)]
pub struct CliArgs {
    /// Target host
    #[arg(short = 'h', long)]
    pub host: Option<String>,

    /// Target port
    #[arg(short = 'p', long, default_value_t = 80)]
    pub port: u16,

    /// Use SSL
    #[arg(short = 's', long)]
    pub ssl: bool,

    /// Target from file
    #[arg(short = 'i', long)]
    pub input_file: Option<String>,

    /// Output file
    #[arg(short = 'o', long)]
    pub output: Option<String>,

    /// JSON output
    #[arg(long)]
    pub json: bool,

    /// Verbose
    #[arg(short = 'v', long)]
    pub verbose: bool,

    /// Timeout in seconds
    #[arg(long, default_value_t = 10)]
    pub timeout: u64,

    /// Custom User-Agent
    #[arg(short = 'a', long)]
    pub user_agent: Option<String>,

    /// Follow redirects
    #[arg(long)]
    pub follow: bool,

    /// List tests
    #[arg(long)]
    pub list: bool,
}

impl CliArgs {
    pub fn build_url(&self) -> String {
        let scheme = if self.ssl { "https" } else { "http" };
        let host = self.host.as_deref().unwrap_or("localhost");
        if self.port == (if self.ssl { 443 } else { 80 }) {
            format!("{}://{}", scheme, host)
        } else {
            format!("{}://{}:{}", scheme, host, self.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_build_url_http() {
        let args = CliArgs {
            host: Some("example.com".to_string()),
            port: 80,
            ssl: false,
            ..Default::default()
        };
        assert_eq!(args.build_url(), "http://example.com");
    }
    
    #[test]
    fn test_build_url_https() {
        let args = CliArgs {
            host: Some("example.com".to_string()),
            port: 443,
            ssl: true,
            ..Default::default()
        };
        assert_eq!(args.build_url(), "https://example.com");
    }
    
    #[test]
    fn test_build_url_custom_port() {
        let args = CliArgs {
            host: Some("example.com".to_string()),
            port: 8080,
            ssl: false,
            ..Default::default()
        };
        assert_eq!(args.build_url(), "http://example.com:8080");
    }
}
