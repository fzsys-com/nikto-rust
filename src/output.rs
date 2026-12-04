
//! Output formatting for scan results.

use crate::scanner::Finding;
use serde::Serialize;

#[derive(Serialize)]
pub struct OutputFinding {
    pub url: String,
    pub status: u16,
    pub test_id: u32,
    pub test_name: String,
    pub category: String,
    pub severity: String,
    pub detail: String,
}

pub fn format_plain(f: &Finding) -> String {
    format!(
        "[{}] [{}] {} — {} ({})",
        f.severity,
        f.category,
        f.test_name,
        f.url,
        f.detail
    )
}

pub fn format_json(f: &Finding) -> String {
    let out = OutputFinding {
        url: f.url.clone(),
        status: f.status,
        test_id: f.test_id,
        test_name: f.test_name.clone(),
        category: f.category.clone(),
        severity: f.severity.clone(),
        detail: f.detail.clone(),
    };
    serde_json::to_string(&out).unwrap_or_default()
}

pub fn format_summary(findings: &[Finding]) -> String {
    let mut by_severity = std::collections::HashMap::new();
    for f in findings {
        *by_severity.entry(f.severity.clone()).or_insert(0u32) += 1;
    }
    
    let mut lines = vec!["=== Nikto-rust Scan Summary ===".to_string()];
    let mut entries: Vec<_> = by_severity.iter().collect();
    entries.sort_by_key(|e| e.0);
    for (sev, count) in entries {
        lines.push(format!("{}: {} finding(s)", sev, count));
    }
    lines.push(format!("Total: {} finding(s)", findings.len()));
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    
    fn test_finding() -> Finding {
        Finding {
            url: "http://example.com".to_string(),
            status: 200,
            test_id: 3,
            test_name: "Web server type".to_string(),
            category: "Info".to_string(),
            severity: "Info".to_string(),
            detail: "Apache".to_string(),
        }
    }
    
    #[test]
    fn test_format_plain() {
        let s = format_plain(&test_finding());
        assert!(s.contains("Info"));
        assert!(s.contains("example.com"));
    }
    
    #[test]
    fn test_format_summary() {
        let findings = vec![test_finding()];
        let s = format_summary(&findings);
        assert!(s.contains("Total: 1"));
    }
}
