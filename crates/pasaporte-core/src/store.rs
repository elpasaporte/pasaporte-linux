//! The store's tree: the names of its entries, read from the file names alone.
//! Nothing here decrypts.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Deeper than any real store; stops a symlink loop.
const MAX_DEPTH: usize = 32;

/// Every entry under [root], as gopass names them (`web/example.com`), sorted.
/// Hidden files and folders (`.git`, `.public-keys`, `.gpg-id`) are not
/// entries; a symlinked folder is followed, as gopass follows it.
pub fn entries(root: &Path) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    walk(root, "", 0, &mut names)?;
    names.sort();
    Ok(names)
}

fn walk(dir: &Path, prefix: &str, depth: usize, names: &mut Vec<String>) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Ok(());
    }
    for item in fs::read_dir(dir)? {
        let item = item?;
        let file_name = item.file_name();
        let Some(file_name) = file_name.to_str() else { continue };
        if file_name.starts_with('.') {
            continue;
        }
        let path = item.path();
        // A broken symlink is skipped, not an error.
        let Ok(meta) = fs::metadata(&path) else { continue };
        if meta.is_dir() {
            walk(&path, &format!("{prefix}{file_name}/"), depth + 1, names)?;
        } else if let Some(stem) = file_name.strip_suffix(".gpg").filter(|stem| !stem.is_empty()) {
            names.push(format!("{prefix}{stem}"));
        }
    }
    Ok(())
}

/// [path] with a leading `~` made [home], as gopass prints `mounts.path`.
pub fn expand_home(path: &str, home: &Path) -> PathBuf {
    match path.strip_prefix('~') {
        Some("") => home.to_path_buf(),
        Some(rest) if rest.starts_with('/') => home.join(&rest[1..]),
        _ => PathBuf::from(path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_entries_and_skips_hidden_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        for file in ["b.gpg", "web/example.com.gpg", "web/deep/x.gpg", ".git/HEAD.gpg", ".gpg-id", "web/.gpg-id", "notes.txt", ".gpg"] {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"").unwrap();
        }
        assert_eq!(entries(root).unwrap(), ["b", "web/deep/x", "web/example.com"]);
    }

    #[cfg(unix)]
    #[test]
    fn follows_symlinked_folders_and_survives_loops() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir(root.join("a")).unwrap();
        fs::write(root.join("a/one.gpg"), b"").unwrap();
        std::os::unix::fs::symlink(root.join("a"), root.join("link")).unwrap();
        std::os::unix::fs::symlink(root, root.join("a/loop")).unwrap();
        std::os::unix::fs::symlink(root.join("missing"), root.join("broken.gpg")).unwrap();
        let names = entries(root).unwrap();
        assert!(names.contains(&"a/one".to_owned()));
        assert!(names.contains(&"link/one".to_owned()));
        assert!(!names.contains(&"broken".to_owned()));
    }

    #[test]
    fn a_missing_store_is_an_error() {
        assert!(entries(Path::new("/nonexistent/pasaporte-test")).is_err());
    }

    #[test]
    fn expands_the_home_folder() {
        let home = Path::new("/home/test");
        assert_eq!(expand_home("~/.local/share/gopass/stores/root", home), home.join(".local/share/gopass/stores/root"));
        assert_eq!(expand_home("~", home), home);
        assert_eq!(expand_home("/srv/store", home), PathBuf::from("/srv/store"));
        assert_eq!(expand_home("~other/store", home), PathBuf::from("~other/store"));
    }
}
