//! Secret redaction for logs, error messages and audit journal entries.

use url::Url;

const REDACTED: &str = "[redacted]";

const SENSITIVE_QUERY_KEYS: &[&str] = &[
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    "signature",
    "sig",
    "token",
    "access_token",
    "refresh_token",
    "client_secret",
    "code",
    "key",
    "api_key",
    "password",
    "auth",
    "temp_auth_token",
];

/// Strip sensitive query parameters and userinfo from a URL before logging or reporting errors.
pub fn redact_url(raw: &str) -> String {
    let Ok(mut url) = Url::parse(raw) else {
        return redact_text(raw, &[]);
    };
    if !url.username().is_empty() || url.password().is_some() {
        let _ = url.set_username("");
        let _ = url.set_password(None);
    }
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            if SENSITIVE_QUERY_KEYS.iter().any(|s| *s == lower) {
                (k.into_owned(), REDACTED.to_owned())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();
    if pairs.is_empty() {
        url.set_query(None);
    } else {
        let mut ser = url.query_pairs_mut();
        ser.clear();
        for (k, v) in pairs {
            ser.append_pair(&k, &v);
        }
    }
    url.to_string()
}

/// Redact known secret values and common credential patterns (`Bearer ...`, `Basic ...`,
/// `OAuth ...`, sensitive query parameters) from arbitrary text.
pub fn redact_text(input: &str, secrets: &[&str]) -> String {
    let mut out = input.to_owned();
    for secret in secrets {
        if secret.len() >= 4 {
            out = out.replace(secret, REDACTED);
        }
    }
    for prefix in ["Bearer ", "Basic ", "OAuth ", "AWS4-HMAC-SHA256 "] {
        out = redact_after_prefix(&out, prefix);
    }
    for key in SENSITIVE_QUERY_KEYS {
        out = redact_query_param(&out, key);
    }
    out
}

fn redact_after_prefix(input: &str, prefix: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        let end_prefix = idx + prefix.len();
        result.push_str(&rest[..end_prefix]);
        result.push_str(REDACTED);
        let after = &rest[end_prefix..];
        let token_len = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '}'))
            .unwrap_or(after.len());
        rest = &after[token_len..];
    }
    result.push_str(rest);
    result
}

fn redact_query_param(input: &str, key: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let needle = format!("{key}=");
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(&needle) {
        let idx = pos + rel;
        let preceded_by_boundary = idx == 0
            || matches!(
                input.as_bytes()[idx - 1],
                b'?' | b'&' | b' ' | b'"' | b'\'' | b'\n'
            );
        let val_start = idx + needle.len();
        if !preceded_by_boundary {
            result.push_str(&input[pos..val_start]);
            pos = val_start;
            continue;
        }
        result.push_str(&input[pos..val_start]);
        result.push_str(REDACTED);
        let after = &input[val_start..];
        let val_len = after
            .find(['&', '#', ' ', '\t', '\n', '\r', '"', '\'', ')'])
            .unwrap_or(after.len());
        pos = val_start + val_len;
    }
    result.push_str(&input[pos..]);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_and_presigned_urls() {
        let s = "Authorization: Bearer super_secret_token_123 failed";
        assert_eq!(
            redact_text(s, &[]),
            "Authorization: Bearer [redacted] failed"
        );

        let url = "https://s3.example.com/bucket/a.txt?X-Amz-Signature=deadbeef&X-Amz-Expires=3600";
        let redacted = redact_url(url);
        assert!(!redacted.contains("deadbeef"));
        assert!(redacted.contains("X-Amz-Expires=3600"));
    }

    #[test]
    fn redacts_explicit_secrets() {
        let out = redact_text("error using my-secret-pass on host", &["my-secret-pass"]);
        assert_eq!(out, "error using [redacted] on host");
    }
}
