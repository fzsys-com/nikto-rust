
//! Built-in Nikto tests: regex patterns to detect vulnerabilities.

use regex::Regex;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct NiktoTest {
    pub id: u32,
    pub name: String,
    pub category: String,
    pub severity: String,
    pub regex: String,
}

pub fn load_builtin_tests() -> Vec<NiktoTest> {
    vec![
        // Server info
        NiktoTest { id: 1, name: "Server OS disclosure".into(), category: "Info".into(), severity: "Low".into(), regex: r"(Server:\s+(Windows|Linux|Darwin|FreeBSD))".into() },
        NiktoTest { id: 2, name: "Server version disclosure".into(), category: "Info".into(), severity: "Low".into(), regex: r"(Server:\s+\S+/[\d.]+|X-Powered-By:.*[\d.]+)".into() },
        NiktoTest { id: 3, name: "Web server type".into(), category: "Info".into(), severity: "Info".into(), regex: r"(Apache|nginx|IIS|Microsoft-IIS|LiteSpeed|Caddy)".into() },
        
        // Missing security headers
        NiktoTest { id: 10, name: "Missing X-Frame-Options".into(), category: "Security Header".into(), severity: "Medium".into(), regex: r"NO_X_FRAME_OPTIONS".into() },
        NiktoTest { id: 11, name: "Missing X-Content-Type-Options".into(), category: "Security Header".into(), severity: "Medium".into(), regex: r"NO_X_CONTENT_TYPE_OPTIONS".into() },
        NiktoTest { id: 12, name: "Missing Strict-Transport-Security".into(), category: "Security Header".into(), severity: "Medium".into(), regex: r"NO_STRICT_TRANSPORT_SECURITY".into() },
        NiktoTest { id: 13, name: "Missing X-XSS-Protection".into(), category: "Security Header".into(), severity: "Low".into(), regex: r"NO_X_XSS_PROTECTION".into() },
        NiktoTest { id: 14, name: "Missing Content-Security-Policy".into(), category: "Security Header".into(), severity: "Medium".into(), regex: r"NO_CONTENT_SECURITY_POLICY".into() },
        
        // Directory listing
        NiktoTest { id: 20, name: "Directory listing enabled".into(), category: "Misconfiguration".into(), severity: "Medium".into(), regex: r"(Index of /|Directory listing for)".into() },
        NiktoTest { id: 21, name: "Default Apache page".into(), category: "Misconfiguration".into(), severity: "Low".into(), regex: r"(Apache[ /]2\.\d+ at|It works!|Apache Test Page)".into() },
        
        // Information disclosure
        NiktoTest { id: 30, name: "PHP info disclosure".into(), category: "Info".into(), severity: "Low".into(), regex: r"(PHP Version|phpinfo\(\))".into() },
        NiktoTest { id: 31, name: ".git directory exposed".into(), category: "Info".into(), severity: "High".into(), regex: r"(\.git/HEAD|git\.git|\.git/config)".into() },
        NiktoTest { id: 32, name: ".env file exposed".into(), category: "Info".into(), severity: "High".into(), regex: r"(\.env\b|ENV_FILE|environment variable)".into() },
        NiktoTest { id: 33, name: "Backup file exposed".into(), category: "Info".into(), severity: "Medium".into(), regex: r"(\.bak$|\.old$|\.swp$|~$|\.[0-9]$)".into() },
        NiktoTest { id: 34, name: "Web server config file".into(), category: "Info".into(), severity: "Medium".into(), regex: r"(phpinfo\.php|info\.php|server-status|server-info)".into() },
        
        // Known vulnerabilities
        NiktoTest { id: 40, name: "Apache mod_status exposed".into(), category: "Vulnerability".into(), severity: "High".into(), regex: r"(Server Status|Apache Server Status|mod_status)".into() },
        NiktoTest { id: 41, name: "PHP CGI vulnerability".into(), category: "Vulnerability".into(), severity: "High".into(), regex: r"(PHP CGI|cgi-bin/php)".into() },
        NiktoTest { id: 42, name: "Directory traversal possible".into(), category: "Vulnerability".into(), severity: "High".into(), regex: r"(\.\./|\.\.\\)".into() },
        NiktoTest { id: 43, name: "SQL injection test point".into(), category: "Vulnerability".into(), severity: "Medium".into(), regex: r"(\?id=|\?page=|\?q=|\?search=)".into() },
        NiktoTest { id: 44, name: "Cross-site scripting test point".into(), category: "Vulnerability".into(), severity: "Medium".into(), regex: r"(<script|onerror=|onload=|javascript:)".into() },
        
        // Weak TLS
        NiktoTest { id: 50, name: "Weak TLS version".into(), category: "TLS".into(), severity: "Medium".into(), regex: r"(TLSv1\.0|TLSv1\.1|SSLv3)".into() },
        NiktoTest { id: 51, name: "Self-signed certificate".into(), category: "TLS".into(), severity: "Low".into(), regex: r"(self-signed|Self-signed)".into() },
        
        // Cookie security
        NiktoTest { id: 60, name: "Cookie without Secure flag".into(), category: "Cookie".into(), severity: "Low".into(), regex: r"NO_SECURE_COOKIE".into() },
        NiktoTest { id: 61, name: "Cookie without HttpOnly flag".into(), category: "Cookie".into(), severity: "Low".into(), regex: r"NO_HTTPONLY_COOKIE".into() },
        
        // Default paths
        NiktoTest { id: 70, name: "Default admin path".into(), category: "Path".into(), severity: "Medium".into(), regex: r"(/admin|/admin/|/administrator|/wp-admin|/manage|/console)".into() },
        NiktoTest { id: 71, name: "Default API path".into(), category: "Path".into(), severity: "Low".into(), regex: r"(/api/|/api/v1|/swagger|/openapi|/graphql)".into() },
        NiktoTest { id: 72, name: "Debug endpoint exposed".into(), category: "Path".into(), severity: "Medium".into(), regex: r"(/debug|/trace|/actuator|/_debug|/devtools)".into() },
    ]
}

pub fn run_tests(
    body: &str,
    headers: &std::collections::HashMap<String, String>,
    url: &str,
) -> Vec<(NiktoTest, String)> {
    let tests = load_builtin_tests();
    let mut findings = Vec::new();
    
    // Build combined text for matching
    let header_str: Vec<String> = headers.iter().map(|(k, v)| format!("{}: {}", k, v)).collect();
    let combined = format!("{}\n{}\n{}", url, header_str.join("\n"), body);
    
    // Check for missing headers (special tests)
    let has_xfo = headers.iter().any(|(k, _)| k.to_lowercase() == "x-frame-options");
    let has_xcto = headers.iter().any(|(k, _)| k.to_lowercase() == "x-content-type-options");
    let has_sts = headers.iter().any(|(k, _)| k.to_lowercase() == "strict-transport-security");
    let has_xxss = headers.iter().any(|(k, _)| k.to_lowercase() == "x-xss-protection");
    let has_csp = headers.iter().any(|(k, _)| k.to_lowercase() == "content-security-policy");
    
    for test in &tests {
        if test.id == 10 && !has_xfo {
            findings.push((test.clone(), "Missing X-Frame-Options header".to_string()));
            continue;
        }
        if test.id == 11 && !has_xcto {
            findings.push((test.clone(), "Missing X-Content-Type-Options header".to_string()));
            continue;
        }
        if test.id == 12 && !has_sts {
            findings.push((test.clone(), "Missing Strict-Transport-Security header".to_string()));
            continue;
        }
        if test.id == 13 && !has_xxss {
            findings.push((test.clone(), "Missing X-XSS-Protection header".to_string()));
            continue;
        }
        if test.id == 14 && !has_csp {
            findings.push((test.clone(), "Missing Content-Security-Policy header".to_string()));
            continue;
        }
        if test.id == 60 {
            let has_insecure_cookie = headers.iter().any(|(k, v)| {
                k.to_lowercase() == "set-cookie" && !v.to_lowercase().contains("secure")
            });
            if has_insecure_cookie {
                findings.push((test.clone(), "Cookie without Secure flag".to_string()));
            }
            continue;
        }
        if test.id == 61 {
            let has_no_httponly = headers.iter().any(|(k, v)| {
                k.to_lowercase() == "set-cookie" && !v.to_lowercase().contains("httponly")
            });
            if has_no_httponly {
                findings.push((test.clone(), "Cookie without HttpOnly flag".to_string()));
            }
            continue;
        }
        
        // Regular regex tests
        if let Ok(re) = Regex::new(&test.regex) {
            if re.is_match(&combined) {
                findings.push((test.clone(), format!("Match: {}", re.find(&combined).map(|m| m.as_str().to_string()).unwrap_or_default())));
            }
        }
    }
    
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    
    #[test]
    fn test_detect_apache() {
        let body = "<html>It works!</html>";
        let mut headers = HashMap::new();
        headers.insert("Server".to_string(), "Apache/2.4.41".to_string());
        let findings = run_tests(body, &headers, "http://example.com");
        assert!(findings.iter().any(|(t, _)| t.id == 3));
    }
    
    #[test]
    fn test_missing_headers() {
        let body = "Hello";
        let headers = HashMap::new();
        let findings = run_tests(body, &headers, "http://example.com");
        assert!(findings.iter().any(|(t, _)| t.id == 10)); // X-Frame-Options
        assert!(findings.iter().any(|(t, _)| t.id == 11)); // X-Content-Type-Options
    }
    
    #[test]
    fn test_no_findings() {
        let body = "Hello World";
        let mut headers = HashMap::new();
        headers.insert("X-Frame-Options".to_string(), "DENY".to_string());
        headers.insert("X-Content-Type-Options".to_string(), "nosniff".to_string());
        headers.insert("Strict-Transport-Security".to_string(), "max-age=31536000".to_string());
        headers.insert("X-XSS-Protection".to_string(), "1".to_string());
        headers.insert("Content-Security-Policy".to_string(), "default-src 'self'".to_string());
        let findings = run_tests(body, &headers, "http://example.com");
        assert!(findings.iter().all(|(t, _)| t.id != 10 && t.id != 11 && t.id != 12 && t.id != 13 && t.id != 14));
    }
}
