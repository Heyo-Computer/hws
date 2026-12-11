//! Web Bot Auth: verifying the HTTP message signature (RFC 9421) an automated
//! client attaches to prove who it is.
//!
//! A signing agent sends three headers:
//!
//! * `Signature-Agent` — the origin that publishes its keys, e.g.
//!   `"https://chatgpt.com"` (or, in newer drafts, a dictionary of them);
//! * `Signature-Input` — which parts of the request are signed, when, and with
//!   which key (`keyid` is the key's RFC 7638 JWK thumbprint), tagged
//!   `tag="web-bot-auth"`;
//! * `Signature` — the Ed25519 signature over the RFC 9421 signature base.
//!
//! The keys live at `<origin>/.well-known/http-message-signatures-directory`,
//! a JWKS. Fetching that is the caller's business (it is I/O, and this module
//! is pure); [`Directory::parse`] reads one and [`verify`] checks a request
//! against it.
//!
//! Only what Web Bot Auth agents sign today is supported: the `@authority`,
//! `@method` and `@path` derived components and the `signature-agent` header.
//! A signature covering anything else gets no verdict rather than a wrong one.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

/// The `tag` Web Bot Auth signatures carry. Other uses of HTTP message
/// signatures are none of this module's business.
pub const TAG: &str = "web-bot-auth";
/// Where an agent's keys are published, under its origin.
pub const DIRECTORY_PATH: &str = "/.well-known/http-message-signatures-directory";
/// Ceiling on each signature header kept for verification.
pub const MAX_HEADER: usize = 2048;
/// Ceiling on a key directory.
pub const MAX_DIRECTORY_BYTES: usize = 64 * 1024;
const MAX_KEYS: usize = 32;
/// Clock skew tolerated on `created`.
const SKEW_SECS: i64 = 60;
/// How long a signature without `expires` stays good after `created`.
const UNBOUNDED_TTL_SECS: i64 = 300;

/// The three headers, as received, clipped to [`MAX_HEADER`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeaders {
    pub signature: Box<str>,
    pub input: Box<str>,
    pub agent: Option<Box<str>>,
}

/// The request facts a signature base can cover.
#[derive(Debug, Clone, Copy)]
pub struct RequestParts<'a> {
    pub authority: &'a str,
    pub method: &'a str,
    pub path: &'a str,
}

/// One agent's published keys, by thumbprint.
#[derive(Debug, Clone, Default)]
pub struct Directory {
    keys: HashMap<String, [u8; 32]>,
}

impl Directory {
    /// Read a JWKS, keeping its Ed25519 keys. Anything else in it is ignored.
    pub fn parse(body: &[u8]) -> Result<Self, String> {
        if body.len() > MAX_DIRECTORY_BYTES {
            return Err(format!("directory is over {MAX_DIRECTORY_BYTES} bytes"));
        }
        let v: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| format!("directory is not JSON: {e}"))?;
        let keys = v
            .get("keys")
            .and_then(|k| k.as_array())
            .ok_or("directory has no keys array")?;
        let mut out = HashMap::new();
        for k in keys.iter().take(MAX_KEYS) {
            if k.get("kty").and_then(|v| v.as_str()) != Some("OKP")
                || k.get("crv").and_then(|v| v.as_str()) != Some("Ed25519")
            {
                continue;
            }
            let Some(x) = k.get("x").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(raw) = URL_SAFE_NO_PAD.decode(x.trim_end_matches('=')) else {
                continue;
            };
            let Ok(public) = <[u8; 32]>::try_from(raw.as_slice()) else {
                continue;
            };
            out.insert(thumbprint(x.trim_end_matches('=')), public);
        }
        if out.is_empty() {
            return Err("directory has no Ed25519 keys".into());
        }
        Ok(Self { keys: out })
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// A directory holding exactly these keys, for tests.
    #[cfg(test)]
    pub fn of(keys: &[[u8; 32]]) -> Self {
        Self {
            keys: keys
                .iter()
                .map(|k| (thumbprint(&URL_SAFE_NO_PAD.encode(k)), *k))
                .collect(),
        }
    }
}

/// RFC 7638 thumbprint of an Ed25519 JWK: base64url(SHA-256) of its required
/// members in lexicographic order, which is how Web Bot Auth names a key.
pub fn thumbprint(x: &str) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// What a signed request turned out to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Signed by a key in the agent's directory, within its validity window.
    Verified { origin: String },
    /// A Web Bot Auth signature that does not check out.
    Invalid {
        origin: String,
        reason: &'static str,
    },
}

/// The parts of a Web Bot Auth signature, before any key is involved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    /// The agent's origin (`https://host[:port]`), where its keys live.
    pub origin: String,
    keyid: String,
    created: Option<i64>,
    expires: Option<i64>,
    /// The signature base, ready to verify.
    base: String,
    signature: Vec<u8>,
}

impl Parsed {
    /// The directory URL to fetch for this signature's keys.
    pub fn directory_url(&self) -> String {
        format!("{}{DIRECTORY_PATH}", self.origin)
    }
}

/// Read a request's signature headers. `None` when they are not a Web Bot
/// Auth signature this module can check; `Err` when they claim to be one and
/// are malformed.
pub fn parse(h: &SignedHeaders, req: RequestParts<'_>) -> Option<Result<Parsed, &'static str>> {
    let inputs = dictionary(&h.input);
    let (label, input) = inputs
        .iter()
        .find(|(_, v)| params(inner_list_params(v)).get("tag").map(|t| unquote(t)) == Some(TAG))?;
    Some(parse_one(h, req, label, input))
}

fn parse_one(
    h: &SignedHeaders,
    req: RequestParts<'_>,
    label: &str,
    input: &str,
) -> Result<Parsed, &'static str> {
    let agent_raw = h.agent.as_deref().ok_or("no Signature-Agent header")?;
    let p = params(inner_list_params(input));
    if let Some(alg) = p.get("alg")
        && unquote(alg) != "ed25519"
    {
        return Err("unsupported alg");
    }
    let keyid = p
        .get("keyid")
        .map(|k| unquote(k).to_string())
        .ok_or("no keyid")?;
    let created = p.get("created").and_then(|c| c.parse().ok());
    let expires = p.get("expires").and_then(|c| c.parse().ok());

    let components = inner_list_items(input).ok_or("malformed Signature-Input")?;
    let mut base = String::new();
    let mut agent_value: Option<String> = None;
    for item in &components {
        let (name, item_params) = match item.split_once(';') {
            Some((n, rest)) => (n, Some(rest)),
            None => (item.as_str(), None),
        };
        let value = match unquote(name) {
            "@authority" => req.authority.to_ascii_lowercase(),
            "@method" => req.method.to_ascii_uppercase(),
            "@path" => req.path.to_string(),
            "signature-agent" => {
                // `;key="x"` selects one member of a dictionary-shaped header.
                let v = match item_params.map(params).and_then(|p| p.get("key").cloned()) {
                    Some(key) => dictionary(agent_raw)
                        .into_iter()
                        .find(|(k, _)| k == unquote(&key))
                        .map(|(_, v)| v)
                        .ok_or("signature-agent key not present")?,
                    None => agent_raw.trim().to_string(),
                };
                agent_value = Some(v.clone());
                v
            }
            _ => return Err("covers an unsupported component"),
        };
        base.push_str(item);
        base.push_str(": ");
        base.push_str(&value);
        base.push('\n');
    }
    base.push_str("\"@signature-params\": ");
    base.push_str(input.trim());

    // The origin is what `signature-agent` says, and it must have been signed:
    // an unsigned agent header would let anyone point at any directory.
    let agent = agent_value.ok_or("signature-agent is not covered")?;
    let origin =
        origin_of(unquote(agent.trim())).ok_or("signature-agent is not an https origin")?;

    let sigs = dictionary(&h.signature);
    let sig = sigs
        .iter()
        .find(|(k, _)| k == label)
        .map(|(_, v)| v.trim())
        .ok_or("no Signature for the label")?;
    let b64 = sig
        .strip_prefix(':')
        .and_then(|s| s.strip_suffix(':'))
        .ok_or("Signature is not a byte sequence")?;
    let signature = STANDARD
        .decode(b64)
        .map_err(|_| "Signature is not base64")?;
    Ok(Parsed {
        origin,
        keyid,
        created,
        expires,
        base,
        signature,
    })
}

/// Check a parsed signature against its agent's directory at `now` (epoch
/// seconds).
pub fn verify(p: &Parsed, dir: &Directory, now: i64) -> Verdict {
    let invalid = |reason| Verdict::Invalid {
        origin: p.origin.clone(),
        reason,
    };
    if let Some(c) = p.created
        && c > now + SKEW_SECS
    {
        return invalid("created in the future");
    }
    match (p.created, p.expires) {
        (_, Some(e)) if e < now => return invalid("expired"),
        (Some(c), None) if c + UNBOUNDED_TTL_SECS < now => return invalid("expired"),
        (None, None) => return invalid("neither created nor expires"),
        _ => {}
    }
    let Some(key) = dir.keys.get(&p.keyid) else {
        return invalid("keyid is not in the agent's directory");
    };
    let public = ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key);
    match public.verify(p.base.as_bytes(), &p.signature) {
        Ok(()) => Verdict::Verified {
            origin: p.origin.clone(),
        },
        Err(_) => invalid("signature does not verify"),
    }
}

/// `https://host[:port]` from a URL, or `None` for anything else.
pub fn origin_of(raw: &str) -> Option<String> {
    let url = url::Url::parse(raw).ok()?;
    if url.scheme() != "https" {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    Some(match url.port() {
        Some(p) => format!("https://{host}:{p}"),
        None => format!("https://{host}"),
    })
}

/// The host of an origin, for matching against the catalog.
pub fn origin_host(origin: &str) -> &str {
    let rest = origin.strip_prefix("https://").unwrap_or(origin);
    rest.split(':').next().unwrap_or(rest)
}

// -- structured fields, as far as these three headers need ------------------

/// Split on `sep` outside quotes and parentheses.
fn split_top(s: &str, sep: char) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut quoted, mut escaped, mut start) = (0i32, false, false, 0);
    for (i, c) in s.char_indices() {
        if quoted {
            match (escaped, c) {
                (true, _) => escaped = false,
                (false, '\\') => escaped = true,
                (false, '"') => quoted = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            '(' => depth += 1,
            ')' => depth -= 1,
            c if c == sep && depth == 0 => {
                out.push(&s[start..i]);
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

/// A dictionary's members as `(key, raw value)`, values untrimmed of params.
fn dictionary(s: &str) -> Vec<(String, String)> {
    split_top(s, ',')
        .into_iter()
        .filter_map(|m| {
            let m = m.trim();
            let (k, v) = m.split_once('=')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

/// The `;k=v` parameters after an inner list's closing parenthesis.
fn inner_list_params(v: &str) -> &str {
    let mut depth = 0i32;
    let mut quoted = false;
    for (i, c) in v.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => {
                depth -= 1;
                if depth == 0 {
                    return &v[i + 1..];
                }
            }
            _ => {}
        }
    }
    ""
}

/// The items of an inner list, `("@authority" "signature-agent";key="a")`,
/// each with its own parameters.
fn inner_list_items(v: &str) -> Option<Vec<String>> {
    let v = v.trim();
    let close = v.len() - inner_list_params(v).len();
    let inner = v.strip_prefix('(')?.get(..close.checked_sub(2)?)?;
    Some(
        split_top(inner, ' ')
            .into_iter()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect(),
    )
}

/// Parameters `;a=1;b="x"` as a map of raw values.
fn params(s: &str) -> HashMap<String, String> {
    split_top(s, ';')
        .into_iter()
        .filter_map(|p| {
            let p = p.trim();
            if p.is_empty() {
                return None;
            }
            let (k, v) = p.split_once('=').unwrap_or((p, "?1"));
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect()
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    s.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const NOW: i64 = 1_735_689_600;

    fn keypair() -> Ed25519KeyPair {
        // A fixed seed, so a failure reproduces.
        Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap()
    }

    fn public(k: &Ed25519KeyPair) -> [u8; 32] {
        k.public_key().as_ref().try_into().unwrap()
    }

    /// Sign the way an agent would: build the base, sign, emit headers.
    fn signed(k: &Ed25519KeyPair, agent: &str, created: i64, expires: i64) -> SignedHeaders {
        let keyid = thumbprint(&URL_SAFE_NO_PAD.encode(public(k)));
        let input = format!(
            r#"("@authority" "signature-agent");created={created};keyid="{keyid}";alg="ed25519";expires={expires};tag="web-bot-auth""#
        );
        let base = format!(
            "\"@authority\": example.com\n\"signature-agent\": {agent}\n\"@signature-params\": {input}"
        );
        let sig = STANDARD.encode(k.sign(base.as_bytes()).as_ref());
        SignedHeaders {
            signature: format!("sig1=:{sig}:").into(),
            input: format!("sig1={input}").into(),
            agent: Some(agent.into()),
        }
    }

    fn req() -> RequestParts<'static> {
        RequestParts {
            authority: "Example.com",
            method: "GET",
            path: "/",
        }
    }

    #[test]
    fn a_good_signature_verifies_against_the_agents_directory() {
        let k = keypair();
        let h = signed(&k, r#""https://agent.example""#, NOW - 10, NOW + 60);
        let p = parse(&h, req()).unwrap().unwrap();
        assert_eq!(p.origin, "https://agent.example");
        assert_eq!(
            p.directory_url(),
            "https://agent.example/.well-known/http-message-signatures-directory"
        );
        assert_eq!(
            verify(&p, &Directory::of(&[public(&k)]), NOW),
            Verdict::Verified {
                origin: "https://agent.example".into()
            }
        );
    }

    #[test]
    fn tampering_expiry_and_unknown_keys_are_invalid() {
        let k = keypair();
        let dir = Directory::of(&[public(&k)]);
        // Signed for one authority, replayed against another.
        let h = signed(&k, r#""https://agent.example""#, NOW - 10, NOW + 60);
        let other = RequestParts {
            authority: "victim.example",
            ..req()
        };
        let p = parse(&h, other).unwrap().unwrap();
        assert!(matches!(
            verify(&p, &dir, NOW),
            Verdict::Invalid {
                reason: "signature does not verify",
                ..
            }
        ));

        let stale = signed(&k, r#""https://agent.example""#, NOW - 600, NOW - 60);
        let p = parse(&stale, req()).unwrap().unwrap();
        assert!(matches!(
            verify(&p, &dir, NOW),
            Verdict::Invalid {
                reason: "expired",
                ..
            }
        ));

        let stranger = Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
        let p = parse(
            &signed(&stranger, r#""https://agent.example""#, NOW, NOW + 60),
            req(),
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            verify(&p, &dir, NOW),
            Verdict::Invalid {
                reason: "keyid is not in the agent's directory",
                ..
            }
        ));
    }

    #[test]
    fn other_signatures_and_plain_http_agents_get_no_verdict_or_an_error() {
        let k = keypair();
        let mut h = signed(&k, r#""https://agent.example""#, NOW, NOW + 60);
        h.input = h.input.replace("web-bot-auth", "something-else").into();
        assert!(parse(&h, req()).is_none());

        let insecure = signed(&k, r#""http://agent.example""#, NOW, NOW + 60);
        assert_eq!(
            parse(&insecure, req()).unwrap().unwrap_err(),
            "signature-agent is not an https origin"
        );

        let mut uncovered = signed(&k, r#""https://agent.example""#, NOW, NOW + 60);
        uncovered.input = uncovered
            .input
            .replace(r#""signature-agent""#, r#""@query""#)
            .into();
        assert_eq!(
            parse(&uncovered, req()).unwrap().unwrap_err(),
            "covers an unsupported component"
        );
    }

    #[test]
    fn a_dictionary_signature_agent_is_selected_by_key() {
        let k = keypair();
        let keyid = thumbprint(&URL_SAFE_NO_PAD.encode(public(&k)));
        let agent = r#"a1="https://agent.example", a2="https://other.example""#;
        let input = format!(
            r#"("@authority" "signature-agent";key="a1");created={NOW};keyid="{keyid}";expires={};tag="web-bot-auth""#,
            NOW + 60
        );
        let base = format!(
            "\"@authority\": example.com\n\"signature-agent\";key=\"a1\": \"https://agent.example\"\n\"@signature-params\": {input}"
        );
        let sig = STANDARD.encode(k.sign(base.as_bytes()).as_ref());
        let h = SignedHeaders {
            signature: format!("sig1=:{sig}:").into(),
            input: format!("sig1={input}").into(),
            agent: Some(agent.into()),
        };
        let p = parse(&h, req()).unwrap().unwrap();
        assert_eq!(p.origin, "https://agent.example");
        assert!(matches!(
            verify(&p, &Directory::of(&[public(&k)]), NOW),
            Verdict::Verified { .. }
        ));
    }

    #[test]
    fn a_directory_keeps_only_ed25519_keys_under_their_thumbprints() {
        let k = keypair();
        let x = URL_SAFE_NO_PAD.encode(public(&k));
        let body = format!(
            r#"{{"keys":[{{"kty":"RSA","n":"x","e":"AQAB"}},{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}]}}"#
        );
        let dir = Directory::parse(body.as_bytes()).unwrap();
        assert_eq!(dir.len(), 1);
        assert!(dir.keys.contains_key(&thumbprint(&x)));
        assert!(Directory::parse(br#"{"keys":[]}"#).is_err());
        assert!(Directory::parse(b"nope").is_err());
    }

    #[test]
    fn the_rfc_7638_thumbprint_matches_the_spec_example() {
        // RFC 8037 appendix A.3.
        assert_eq!(
            thumbprint("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
    }
}
