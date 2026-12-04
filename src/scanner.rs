
//! Web scanner: fetch pages and run Nikto tests.

use crate::tests::{run_tests, NiktoTest};
use reqwest::Client;
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Finding {
    pub url: String,
    pub status: u16,
    pub test_id: u32,
    pub test_name: String,
    pub category: String,
    pub severity: String,
    pub detail: String,
}

pub struct Scanner {
    client: Client,
    follow: bool,
}

impl Scanner {
    pub fn new(timeout: u64, user_agent: Option<&str>, follow: bool) -> Self {
        let mut builder = Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(timeout));
        
        if let Some(ua) = user_agent {
            builder = builder.user_agent(ua);
        } else {
            builder = builder.user_agent("Mozilla/5.0 (compatible; nikto-rust/0.1)");
        }
        
        if follow {
            builder = builder.redirect(reqwest::redirect::Policy::limited(10));
        }
        
        Self {
            client: builder.build().unwrap(),
            follow,
        }
    }
    
    pub async fn scan(&self, url: &str) -> anyhow::Result<Vec<Finding>> {
        let url = if url.starts_with("http") {
            url.to_string()
        } else {
            format!("http://{}", url)
        };
        
        let response = self.client.get(&url).send().await?;
        let status = response.status().as_u16();
        
        let headers_map: HashMap<String, String> = response
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                v.to_str().ok().map(|s| (k.to_string(), s.to_string()))
            })
            .collect();
        
        let body = response.text().await.unwrap_or_default();
        
        let raw_findings = run_tests(&body, &headers_map, &url);
        
        let findings: Vec<Finding> = raw_findings
            .into_iter()
            .map(|(test, detail)| Finding {
                url: url.clone(),
                status,
                test_id: test.id,
                test_name: test.name,
                category: test.category,
                severity: test.severity,
                detail,
            })
            .collect();
        
        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_scanner_creation() {
        let scanner = Scanner::new(10, None, false);
        assert!(!scanner.follow);
    }
}
