//! `robots.txt`, parsed far enough to answer one question: did this crawler
//! fetch a path the deployment asked it not to?
//!
//! RFC 9309 semantics, kept small:
//!
//! * A group is one or more `User-agent` lines followed by rules. A crawler
//!   obeys every group naming one of its product tokens, and only when none
//!   does, the `*` groups.
//! * The longest matching rule wins; on a tie `Allow` wins. `*` matches any
//!   run of characters and a trailing `$` anchors the end.
//! * Anything else — `Crawl-delay`, `Sitemap`, unknown keys — is ignored.
//!
//! The file is attacker-influenced only in the sense that a tenant writes it,
//! so everything is capped: bytes read, groups, rules and pattern length.

/// Read at most this much of a `robots.txt`. Google stops at 500 KiB; a
/// detector can stop far sooner.
pub const MAX_ROBOTS_BYTES: usize = 64 * 1024;
const MAX_RULES: usize = 1024;
const MAX_PATTERN: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    allow: bool,
    pattern: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Group {
    /// Lowercased product tokens; `*` for the default group.
    agents: Vec<String>,
    rules: Vec<Rule>,
}

/// One parsed `robots.txt`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Robots {
    groups: Vec<Group>,
}

impl Robots {
    /// Parse leniently: a line that is not `key: value` is skipped, which is
    /// what crawlers themselves do.
    pub fn parse(body: &str) -> Self {
        let mut end = body.len().min(MAX_ROBOTS_BYTES);
        while !body.is_char_boundary(end) {
            end -= 1;
        }
        let body = &body[..end];
        let mut groups: Vec<Group> = Vec::new();
        let mut rules = 0usize;
        // Whether the last meaningful line was a `User-agent`, so consecutive
        // ones share a group.
        let mut collecting_agents = false;
        for raw in body.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            match key.as_str() {
                "user-agent" => {
                    if !collecting_agents || groups.is_empty() {
                        groups.push(Group::default());
                    }
                    collecting_agents = true;
                    if let Some(g) = groups.last_mut() {
                        g.agents.push(value.to_ascii_lowercase());
                    }
                }
                "allow" | "disallow" => {
                    collecting_agents = false;
                    // A rule before any User-agent line belongs to no group.
                    let Some(g) = groups.last_mut() else { continue };
                    // `Disallow:` with no path allows everything: no rule.
                    if value.is_empty() || rules >= MAX_RULES || value.len() > MAX_PATTERN {
                        continue;
                    }
                    rules += 1;
                    g.rules.push(Rule {
                        allow: key == "allow",
                        pattern: value.to_string(),
                    });
                }
                _ => collecting_agents = false,
            }
        }
        Self { groups }
    }

    /// The `Disallow` pattern that forbids `path` to a crawler sending any of
    /// `tokens`, or `None` when the path is allowed.
    pub fn disallowed_by(&self, tokens: &[&str], path: &str) -> Option<&str> {
        let named: Vec<&Group> = self
            .groups
            .iter()
            .filter(|g| {
                g.agents.iter().any(|a| {
                    a != "*"
                        && tokens
                            .iter()
                            .any(|t| t.to_ascii_lowercase().starts_with(a.as_str()))
                })
            })
            .collect();
        let groups = if named.is_empty() {
            self.groups
                .iter()
                .filter(|g| g.agents.iter().any(|a| a == "*"))
                .collect()
        } else {
            named
        };
        let mut best: Option<&Rule> = None;
        for rule in groups.iter().flat_map(|g| g.rules.iter()) {
            if !matches(&rule.pattern, path) {
                continue;
            }
            best = match best {
                None => Some(rule),
                Some(b) if rule.pattern.len() > b.pattern.len() => Some(rule),
                Some(b) if rule.pattern.len() == b.pattern.len() && rule.allow && !b.allow => {
                    Some(rule)
                }
                keep => keep,
            };
        }
        best.filter(|r| !r.allow).map(|r| r.pattern.as_str())
    }
}

/// RFC 9309 path matching: a prefix match where `*` is any run of characters
/// and a trailing `$` anchors the end.
fn matches(pattern: &str, path: &str) -> bool {
    let (pattern, anchored) = match pattern.strip_suffix('$') {
        Some(p) => (p, true),
        None => (pattern, false),
    };
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = path;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
            continue;
        }
        let last = i == parts.len() - 1;
        if last && anchored {
            return rest.ends_with(part);
        }
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    !anchored || rest.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "\
# a comment
User-agent: GPTBot
User-agent: CCBot
Disallow: /

User-agent: Googlebot
Disallow: /private
Allow: /private/press

User-agent: *
Disallow: /admin   # trailing comment
Disallow: /*.pdf$
Disallow:
Crawl-delay: 10
Sitemap: https://example.com/sitemap.xml
";

    #[test]
    fn a_named_group_applies_to_every_agent_it_lists() {
        let r = Robots::parse(FILE);
        assert_eq!(r.disallowed_by(&["GPTBot"], "/anything"), Some("/"));
        assert_eq!(r.disallowed_by(&["CCBot"], "/"), Some("/"));
    }

    #[test]
    fn the_longest_rule_wins_and_allow_breaks_a_tie() {
        let r = Robots::parse(FILE);
        let google = ["Googlebot", "GoogleOther"];
        assert_eq!(r.disallowed_by(&google, "/private/x"), Some("/private"));
        assert_eq!(r.disallowed_by(&google, "/private/press/today"), None);
        // Googlebot has its own group, so the `*` rules do not apply to it.
        assert_eq!(r.disallowed_by(&google, "/admin"), None);
        let tie = Robots::parse("User-agent: *\nDisallow: /a\nAllow: /a\n");
        assert_eq!(tie.disallowed_by(&["x"], "/a"), None);
    }

    #[test]
    fn an_unnamed_crawler_falls_back_to_the_star_group() {
        let r = Robots::parse(FILE);
        assert_eq!(
            r.disallowed_by(&["bingbot"], "/admin/users"),
            Some("/admin")
        );
        assert_eq!(
            r.disallowed_by(&["bingbot"], "/docs/a.pdf"),
            Some("/*.pdf$")
        );
        assert_eq!(r.disallowed_by(&["bingbot"], "/docs/a.pdf?x=1"), None);
        assert_eq!(r.disallowed_by(&["bingbot"], "/blog"), None);
    }

    #[test]
    fn no_file_and_an_empty_disallow_allow_everything() {
        assert_eq!(Robots::parse("").disallowed_by(&["GPTBot"], "/x"), None);
        let open = Robots::parse("User-agent: *\nDisallow:\n");
        assert_eq!(open.disallowed_by(&["GPTBot"], "/x"), None);
    }

    #[test]
    fn wildcards_match_runs_and_dollar_anchors() {
        assert!(matches("/a*/c", "/abc/c/d"));
        assert!(matches("/*.php$", "/x/index.php"));
        assert!(!matches("/*.php$", "/x/index.php5"));
        assert!(matches("/fish*", "/fish.html"));
        assert!(matches("/fish$", "/fish"));
        assert!(!matches("/fish$", "/fishes"));
        assert!(!matches("/fish", "/Fish"));
    }
}
