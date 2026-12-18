use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    pub kind: String,
    pub line: usize,
    pub preview: String,
}

#[derive(Debug, Clone)]
pub struct SecretScanResult {
    pub findings: Vec<SecretFinding>,
    pub redacted_text: String,
}

struct SecretRule {
    kind: &'static str,
    regex: Regex,
}

fn rules() -> &'static Vec<SecretRule> {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[(&str, &str)] = &[
            (
                "PRIVATE_KEY",
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            ),
            ("ANTHROPIC_KEY", r"sk-ant-[A-Za-z0-9\-_]{20,}"),
            ("OPENAI_KEY", r"sk-(?:proj-)?[A-Za-z0-9\-_]{20,}"),
            ("AWS_ACCESS_KEY", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            ("GITHUB_TOKEN", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b"),
            ("GITHUB_PAT", r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
            ("GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
            ("SLACK_TOKEN", r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
            ("STRIPE_SECRET", r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b"),
            (
                "DB_CREDENTIAL_URI",
                r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]+:[^@\s/]+@[^\s]+",
            ),
        ];

        specs
            .iter()
            .filter_map(|(kind, pat)| {
                Regex::new(pat)
                    .ok()
                    .map(|regex| SecretRule { kind, regex })
            })
            .collect()
    })
}

/// Scans text for high-confidence credentials/secrets and returns both the findings
/// and a safely redacted version of the text.
pub fn scan_and_redact(input: &str) -> SecretScanResult {
    let mut findings = Vec::new();
    let mut redacted = input.to_string();

    for rule in rules() {
        for m in rule.regex.find_iter(input) {
            let line = input[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            let raw = m.as_str();
            let preview = if raw.len() > 10 {
                format!("{}…{}", &raw[..4], &raw[raw.len() - 3..])
            } else {
                "***".to_string()
            };
            findings.push(SecretFinding {
                kind: rule.kind.to_string(),
                line,
                preview,
            });
        }

        if rule.regex.is_match(&redacted) {
            let replacement = format!("[REDACTED_BY_ODIN:{}]", rule.kind);
            redacted = rule.regex.replace_all(&redacted, replacement.as_str()).into_owned();
        }
    }

    SecretScanResult {
        findings,
        redacted_text: redacted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_redacts_secrets() {
        let sample = "API=AKIA1234567890ABCDEF\nURL=postgres://admin:supersecret@db.local:5432/prod\nOK=hello";
        let res = scan_and_redact(sample);
        assert_eq!(res.findings.len(), 2);
        assert!(res.redacted_text.contains("[REDACTED_BY_ODIN:AWS_ACCESS_KEY]"));
        assert!(res.redacted_text.contains("[REDACTED_BY_ODIN:DB_CREDENTIAL_URI]"));
        assert!(!res.redacted_text.contains("supersecret"));
        assert!(res.redacted_text.contains("OK=hello"));
    }
}
