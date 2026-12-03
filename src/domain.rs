use std::io::BufRead;

use anyhow::anyhow;
use hashbrown::HashSet;
use regex::{RegexSet, RegexSetBuilder};

pub struct DomainMatcher {
    regexp: RegexSet,
    suffix: HashSet<String>,
    exact: HashSet<String>,
}

impl DomainMatcher {
    pub fn from_reader(reader: impl BufRead) -> Result<Self, anyhow::Error> {
        let mut regexps = Vec::new();
        let mut suffix = HashSet::new();
        let mut exact = HashSet::new();
        for line in reader.lines() {
            let line = line?;
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (kind, rule) = line
                .split_once(':')
                .ok_or_else(|| anyhow!("failed to find type for line {line}"))?;
            let rule = rule.trim();
            if rule.is_empty() {
                continue;
            }
            match kind {
                "regexp" => regexps.push(rule.to_string()),
                "domain" if rule == "." => continue,
                "domain" => {
                    suffix.insert(rule.trim_matches('.').to_ascii_lowercase());
                }
                "full" => {
                    exact.insert(rule.trim_matches('.').to_ascii_lowercase());
                }
                _ => return Err(anyhow!("unknown domain rule type {kind}")),
            }
        }
        suffix.shrink_to_fit();
        exact.shrink_to_fit();
        Ok(Self {
            regexp: RegexSetBuilder::new(regexps)
                .case_insensitive(true)
                .build()?,
            suffix,
            exact,
        })
    }

    pub fn match_domain(&self, name: &str) -> bool {
        let name = name.trim_matches('.');
        let lower = name
            .bytes()
            .any(|byte| byte.is_ascii_uppercase())
            .then(|| name.to_ascii_lowercase());
        let name = lower.as_deref().unwrap_or(name);
        if self.exact.contains(name) {
            return true;
        }
        let mut suffix = name;
        while !suffix.is_empty() {
            if self.suffix.contains(suffix) {
                return true;
            }
            let Some((_, remainder)) = suffix.split_once('.') else {
                break;
            };
            suffix = remainder;
        }
        self.regexp.is_match(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_suffix_and_regex_rules_independently() {
        let rules = b"\r\n # comment\r\nfull:ExAmPlE.COM.\r\ndomain:Example.NET\nregexp:^WWW[0-9]+\\.example\\.org$\n";
        let matcher = DomainMatcher::from_reader(&rules[..]).unwrap();
        for name in [".eXample.com", "a.EXAMPLE.NET.", "www2.example.org"] {
            assert!(matcher.match_domain(name), "{name}");
        }
        for name in [
            "",
            ".",
            "a.Example.com",
            "notexample.net",
            r"example\046net",
        ] {
            assert!(!matcher.match_domain(name), "{name}");
        }
    }
}
