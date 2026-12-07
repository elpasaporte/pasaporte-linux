//! Ranks entry names against what was typed, the way a fuzzy finder does:
//! every character of the query must appear in order, and matches that start
//! words, run together, or sit in the last path segment rank higher.
//!
//! `gh` finds `dev/github.com/parham`, and puts it above `shopping/greenhouse`
//! because the match is contiguous. The rule and its tests are the ones
//! pasaporte-android's `Search` carries, so both apps order results alike.

const CONTIGUOUS: i64 = 8;
const WORD_START: i64 = 6;
const IN_LEAF: i64 = 2;
const LENGTH_WEIGHT: i64 = 100;
const BOUNDARIES: [char; 6] = ['/', '.', '-', '_', ' ', '@'];

/// The names that match [query], best first; all of them, in order, when it is empty.
pub fn rank<'a>(query: &str, names: &'a [String]) -> Vec<&'a str> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return names.iter().map(String::as_str).collect();
    }
    let mut scored: Vec<(&str, i64)> =
        names.iter().filter_map(|name| score(&needle, &name.to_lowercase()).map(|s| (name.as_str(), s))).collect();
    scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    scored.into_iter().map(|(name, _)| name).collect()
}

/// `None` when [needle] is not a subsequence of [haystack]; both are lower case.
pub fn score(needle: &str, haystack: &str) -> Option<i64> {
    let chars: Vec<char> = haystack.chars().collect();
    let leaf_start = chars.iter().rposition(|&c| c == '/').map_or(0, |i| i + 1);
    let mut total = 0;
    let mut from = 0;
    let mut previous: Option<usize> = None;
    for wanted in needle.chars() {
        let at = from + chars[from..].iter().position(|&c| c == wanted)?;
        total += if previous.is_some_and(|p| at == p + 1) {
            CONTIGUOUS
        } else if at == 0 || BOUNDARIES.contains(&chars[at - 1]) {
            WORD_START
        } else {
            1
        };
        if at >= leaf_start {
            total += IN_LEAF;
        }
        previous = Some(at);
        from = at + 1;
    }
    // Prefer the shorter name when everything else is equal.
    Some(total * LENGTH_WEIGHT - i64::try_from(chars.len()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn contiguous_matches_rank_first() {
        let all = names(&["shopping/greenhouse", "dev/github.com/parham"]);
        assert_eq!(rank("gh", &all), ["dev/github.com/parham", "shopping/greenhouse"]);
    }

    #[test]
    fn non_subsequences_are_dropped() {
        let all = names(&["mail/fastmail", "bank/ing"]);
        assert_eq!(rank("xyz", &all), Vec::<&str>::new());
    }

    #[test]
    fn an_empty_query_keeps_everything_in_order() {
        let all = names(&["b", "a"]);
        assert_eq!(rank("  ", &all), ["b", "a"]);
    }

    #[test]
    fn case_does_not_matter() {
        let all = names(&["Work/GitLab"]);
        assert_eq!(rank("gitlab", &all), ["Work/GitLab"]);
    }

    #[test]
    fn the_leaf_beats_the_folder() {
        let all = names(&["mail/other", "other/mail"]);
        assert_eq!(rank("mail", &all), ["other/mail", "mail/other"]);
    }

    #[test]
    fn non_ascii_names_do_not_panic() {
        let all = names(&["خانه/بانک", "café/naïve"]);
        assert_eq!(rank("بانک", &all), ["خانه/بانک"]);
        assert_eq!(rank("ïv", &all), ["café/naïve"]);
    }
}
