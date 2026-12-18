//! A log line's template, as the watcher keys its `log` observations, and the hash it leaves the host as.
//!
//! One definition for both sides: the sensor's watcher (which templates every line it sees and sends only the hash)
//! and drain (which, inside a probe, finds the lines whose template has a given hash). If the two computed it
//! differently, a hit could never be traced back to its lines.

use sha2::{Digest, Sha256};

/// A log line's shape: each token holding a digit becomes `<*>`, and quoted text `"<*>"` (as Drain does). Capped,
/// so a long line costs one key, not its length.
pub fn template(message: &str) -> String {
    let mut out = String::new();
    let mut open: Option<char> = None; // inside quoted text that spans tokens
    for tok in message.split_whitespace() {
        if let Some(q) = open {
            if tok.contains(q) {
                open = None;
            }
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        if let Some(q) = tok.chars().next().filter(|c| *c == '"' || *c == '\'') {
            out.push_str("\"<*>\"");
            if !tok[1..].contains(q) {
                open = Some(q);
            }
        } else if tok.bytes().any(|b| b.is_ascii_digit()) {
            out.push_str("<*>");
        } else {
            out.push_str(tok);
        }
        if out.len() > 200 {
            break;
        }
    }
    out
}

/// How a template leaves the host: `sha256:` and the first 8 bytes of its SHA-256, in hex. A template is free text
/// from a log line, and a line may carry what it should not (sudo logs whole command lines).
pub fn hash(template: &str) -> String {
    let digest = Sha256::digest(template.as_bytes());
    format!("sha256:{}", digest[..8].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_mask_numbers_and_quotes() {
        assert_eq!(template("GET /orders/1234 took 35ms"), "GET <*> took <*>");
        assert_eq!(template("user \"alice smith\" logged in"), "user \"<*>\" logged in");
        assert_eq!(template("key 'x' set"), "key \"<*>\" set");
        assert_eq!(template("slow query"), "slow query");
        assert_eq!(template("a  b\tc"), "a b c");
    }

    #[test]
    fn hashes_are_short_and_stable() {
        let h = hash("slow query");
        assert!(h.starts_with("sha256:") && h.len() == 23);
        assert_eq!(h, hash("slow query"));
        assert_ne!(h, hash("slow query <*>"));
        // the value pinned: drain and the sensor must agree, release after release
        assert_eq!(hash(""), "sha256:e3b0c44298fc1c14");
    }
}
