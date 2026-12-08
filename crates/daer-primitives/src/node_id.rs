// SPDX-License-Identifier: AGPL-3.0-only

//! Canonical node identifier normalization and subscription namespace helpers (ADR-0058).
//!
//! Subscription nodes live in the reserved `@<sub_name>:<slug>` namespace where `<slug>` is a
//! Unicode-safe kebab-case identifier (shell-safe, whitespace-free, CJK-preserving). Hand-written
//! `[[node]]` and `[[subscription]]` names cannot contain whitespace or `@`, `:`, `/`.

/// Normalizes a raw node remark into a Unicode-safe kebab-case slug.
///
/// - ASCII letters are lowercased (`A-Z` -> `a-z`);
/// - Unicode alphanumeric characters (including CJK, Kana, Hangul) are preserved;
/// - whitespace, punctuation, symbols, and emojis collapse into a single `-`;
/// - leading and trailing `-` are trimmed.
#[must_use]
pub fn slugify(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut pending_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            out.push(ch.to_ascii_lowercase());
        } else if ch.is_alphanumeric() {
            if pending_dash && !out.is_empty() {
                out.push('-');
            }
            pending_dash = false;
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
        } else if !out.is_empty() {
            pending_dash = true;
        }
    }
    out
}

/// Assigns deterministic, collision-free slugs within one subscription or file.
///
/// Empty remarks fall back to `node-<index>` (1-based). Collisions receive `-2`, `-3`, …
/// suffixes in link order.
#[derive(Debug, Default)]
pub struct SlugDeduplicator {
    seen: std::collections::HashSet<String>,
}

impl SlugDeduplicator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Normalizes `raw` (falling back to `node-<index + 1>` when empty) and guarantees
    /// uniqueness within this deduplicator.
    pub fn next_slug(&mut self, raw: &str, index: usize) -> String {
        let base = {
            let s = slugify(raw);
            if s.is_empty() {
                format!("node-{}", index + 1)
            } else {
                s
            }
        };
        if self.seen.insert(base.clone()) {
            return base;
        }
        let mut suffix = 2usize;
        loop {
            let candidate = format!("{base}-{suffix}");
            if self.seen.insert(candidate.clone()) {
                return candidate;
            }
            suffix += 1;
        }
    }
}

/// Formats a subscription-originated canonical node ID: `@<subscription>:<slug>`.
#[must_use]
pub fn format_subscription_node(subscription: &str, slug: &str) -> String {
    format!("@{subscription}:{slug}")
}

/// Splits a canonical subscription node ID (`@<subscription>:<slug>`) into `(subscription, slug)`.
///
/// Returns `None` for hand-written inline node names or malformed strings.
#[must_use]
pub fn split_subscription_node(id: &str) -> Option<(&str, &str)> {
    let rest = id.strip_prefix('@')?;
    let (sub, slug) = rest.split_once(':')?;
    if sub.is_empty() || slug.is_empty() {
        return None;
    }
    Some((sub, slug))
}

/// Validates a hand-written identifier (`[[node]].name` or `[[subscription]].name`).
///
/// Forbids empty strings, whitespace, and the reserved namespace characters `@`, `:`, and `/`.
pub fn validate_inline_identifier(name: &str) -> Result<(), &'static str> {
    if name.trim().is_empty() {
        return Err("identifier must not be empty");
    }
    if name.chars().any(char::is_whitespace) {
        return Err("identifier must not contain whitespace (use kebab-case, e.g. `hk-01`)");
    }
    if name.contains('@') || name.contains(':') || name.contains('/') {
        return Err(
            "identifier must not contain `@`, `:`, or `/` (reserved for `@<subscription>:<node>`)",
        );
    }
    Ok(())
}

/// Outcome of resolving a user-supplied node selector against an ordered candidate list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectorError {
    /// No candidate matched the selector.
    NotFound,
    /// Multiple candidates matched; carries the matching candidate names.
    Ambiguous(Vec<String>),
}

/// Resolves a user-supplied selector against `candidates` using one canonical precedence:
///
/// 1. Exact full match (`@superman:japan-vip-01` or `hk-01`)
/// 2. Optional 1-based index (`1..=candidates.len()`, when `allow_index` is true)
/// 3. Unique exact slug after `@<sub_name>:` (`japan-vip-01`)
/// 4. Unique case-insensitive exact or slug match
/// 5. Unique case-insensitive substring match
///
/// Returns the matched index in `candidates`, or [`SelectorError`].
pub fn resolve_selector(
    selector: &str,
    candidates: &[String],
    allow_index: bool,
) -> Result<usize, SelectorError> {
    if selector.trim().is_empty() {
        return Err(SelectorError::NotFound);
    }
    if let Some(idx) = candidates.iter().position(|c| c == selector) {
        return Ok(idx);
    }
    if allow_index
        && let Ok(index) = selector.parse::<usize>()
        && index >= 1
        && index <= candidates.len()
    {
        return Ok(index - 1);
    }
    let slug_matches: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| split_subscription_node(c).is_some_and(|(_, slug)| slug == selector))
        .map(|(i, _)| i)
        .collect();
    if slug_matches.len() == 1 {
        return Ok(slug_matches[0]);
    }
    if slug_matches.len() > 1 {
        return Err(SelectorError::Ambiguous(
            slug_matches
                .iter()
                .map(|&i| candidates[i].clone())
                .collect(),
        ));
    }

    let ci_matches: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            c.eq_ignore_ascii_case(selector)
                || split_subscription_node(c)
                    .is_some_and(|(_, slug)| slug.eq_ignore_ascii_case(selector))
        })
        .map(|(i, _)| i)
        .collect();
    if ci_matches.len() == 1 {
        return Ok(ci_matches[0]);
    }
    if ci_matches.len() > 1 {
        return Err(SelectorError::Ambiguous(
            ci_matches.iter().map(|&i| candidates[i].clone()).collect(),
        ));
    }

    let needle = selector.to_ascii_lowercase();
    let sub_matches: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| c.to_ascii_lowercase().contains(&needle))
        .map(|(i, _)| i)
        .collect();
    match sub_matches.len() {
        1 => Ok(sub_matches[0]),
        0 => Err(SelectorError::NotFound),
        _ => Err(SelectorError::Ambiguous(
            sub_matches.iter().map(|&i| candidates[i].clone()).collect(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugifies_ascii_cjk_and_symbols_into_kebab_case() {
        assert_eq!(slugify("US VIP 01"), "us-vip-01");
        assert_eq!(slugify("Japan VIP 01"), "japan-vip-01");
        assert_eq!(
            slugify("Website: user.totorofree.com"),
            "website-user-totorofree-com"
        );
        assert_eq!(slugify("🇭🇰 香港 01 | IPLC 2x"), "香港-01-iplc-2x");
        assert_eq!(slugify("  ___---Tokyo___01---  "), "tokyo-01");
        assert_eq!(slugify("🇺🇸🇯🇵"), "");
        assert_eq!(slugify("   "), "");
    }

    #[test]
    fn formats_and_splits_subscription_node_ids() {
        let id = format_subscription_node("superman", "japan-vip-01");
        assert_eq!(id, "@superman:japan-vip-01");
        assert_eq!(
            split_subscription_node(&id),
            Some(("superman", "japan-vip-01"))
        );
        assert_eq!(split_subscription_node("hk-01"), None);
        assert_eq!(split_subscription_node("@superman:"), None);
        assert_eq!(split_subscription_node("@:japan"), None);
    }

    #[test]
    fn validates_inline_identifiers() {
        assert!(validate_inline_identifier("hk-01").is_ok());
        assert!(validate_inline_identifier("my_sub.prod").is_ok());
        assert!(validate_inline_identifier("日本-01").is_ok());
        assert!(validate_inline_identifier("").is_err());
        assert!(validate_inline_identifier("hk 01").is_err());
        assert!(validate_inline_identifier("@superman:hk-01").is_err());
        assert!(validate_inline_identifier("sub/hk-01").is_err());
        assert!(validate_inline_identifier("a:b").is_err());
    }

    #[test]
    fn slug_deduplicator_handles_collisions_and_empty_remarks() {
        let mut dedup = SlugDeduplicator::new();
        assert_eq!(dedup.next_slug("US VIP 01", 0), "us-vip-01");
        assert_eq!(dedup.next_slug("US_VIP_01", 1), "us-vip-01-2");
        assert_eq!(dedup.next_slug("us-vip-01", 2), "us-vip-01-3");
        assert_eq!(dedup.next_slug("🇺🇸", 3), "node-4");
    }

    #[test]
    fn resolve_selector_precedence_and_ambiguity() {
        let candidates = vec![
            "hk-01".to_owned(),
            "@a:japan-01".to_owned(),
            "@b:japan-01".to_owned(),
            "@a:singapore".to_owned(),
        ];
        // Exact match
        assert_eq!(resolve_selector("@a:japan-01", &candidates, true), Ok(1));
        // 1-based index enabled vs disabled
        assert_eq!(resolve_selector("4", &candidates, true), Ok(3));
        assert_eq!(
            resolve_selector("4", &candidates, false),
            Err(SelectorError::NotFound)
        );
        // Unique slug
        assert_eq!(resolve_selector("singapore", &candidates, false), Ok(3));
        // Ambiguous slug across two subscriptions
        assert_eq!(
            resolve_selector("japan-01", &candidates, false),
            Err(SelectorError::Ambiguous(vec![
                "@a:japan-01".to_owned(),
                "@b:japan-01".to_owned(),
            ]))
        );
        // Unique case-insensitive substring
        assert_eq!(resolve_selector("SINGA", &candidates, false), Ok(3));
        // Not found
        assert_eq!(
            resolve_selector("nonexistent", &candidates, true),
            Err(SelectorError::NotFound)
        );
        // Empty / whitespace selector must never match even a single-candidate list
        let single = vec!["only-node".to_owned()];
        assert_eq!(
            resolve_selector("", &single, true),
            Err(SelectorError::NotFound)
        );
        assert_eq!(
            resolve_selector("   ", &single, true),
            Err(SelectorError::NotFound)
        );
        // Ambiguous case-insensitive exact match stops before broader substring matching
        let ci_candidates = vec![
            "@a:tokyo".to_owned(),
            "@b:tokyo".to_owned(),
            "@c:tokyo-backup".to_owned(),
        ];
        assert_eq!(
            resolve_selector("TOKYO", &ci_candidates, false),
            Err(SelectorError::Ambiguous(vec![
                "@a:tokyo".to_owned(),
                "@b:tokyo".to_owned(),
            ]))
        );
    }
}
