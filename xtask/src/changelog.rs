//! `cargo xtask changelog`: move the changelog entries of `changelog.d` to
//! `CHANGELOG.md`.
//!
//! Each pull request adds its own file to `changelog.d`, so parallel
//! branches do not change the same lines of `CHANGELOG.md`. The maintainer
//! runs this command one time, before a release.

use std::path::{Path, PathBuf};

use smop::prelude::*;

/// The directory of the entries, relative to the repository root.
const DIR: &str = "changelog.d";

/// The part of `CHANGELOG.md` that takes the entries.
const UNRELEASED: &str = "## Unreleased";

/// The sections that an entry can have.
const SECTIONS: &[&str] = &[
    "Breaking changes",
    "Added",
    "Changed",
    "Fixed",
    "Security",
    "Upgrade",
];

/// The entry files, sorted by name. The README is not an entry. A commit
/// from before `changelog.d` has none.
pub fn entries(root: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let dir = root.join(DIR);
    if !dir.is_dir() {
        return Ok(files);
    }
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.file_name().is_some_and(|name| name != "README.md") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Splits an entry file into `(section, text)` pairs.
fn sections(text: &str) -> Result<Vec<(&str, String)>> {
    let mut found: Vec<(&str, String)> = Vec::new();
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("### ") {
            let name = name.trim();
            ensure!(
                SECTIONS.contains(&name),
                "unknown section {name:?}; use one of {}",
                SECTIONS.join(", ")
            );
            found.push((name, String::new()));
        } else if line.starts_with("# ") || line.starts_with("## ") {
            bail!("the heading {line:?} is not a `### ` section");
        } else if let Some((_, body)) = found.last_mut() {
            body.push_str(line);
            body.push('\n');
        } else {
            ensure!(
                line.trim().is_empty(),
                "the text {line:?} is before the first `### ` section"
            );
        }
    }
    ensure!(!found.is_empty(), "no `### ` section");
    for (name, body) in &mut found {
        *body = body.trim_matches('\n').to_owned();
        ensure!(
            body.starts_with("- "),
            "the section {name:?} does not start with a `- ` item"
        );
    }
    Ok(found)
}

/// Adds one section text to the "Unreleased" part of a changelog: at the end
/// of the first section with that name, or as a new last section.
fn insert(changelog: &str, section: &str, body: &str) -> Result<String> {
    let mut lines: Vec<&str> = changelog.lines().collect();
    let start = lines
        .iter()
        .position(|line| *line == UNRELEASED)
        .with_context(|| format!("CHANGELOG.md has no `{UNRELEASED}` line"))?
        + 1;
    let next = |from: usize, prefixes: &[&str]| {
        lines[from..]
            .iter()
            .position(|line| prefixes.iter().any(|p| line.starts_with(p)))
            .map_or(lines.len(), |n| from + n)
    };
    let end = next(start, &["## "]);
    let heading = format!("### {section}");
    let found = lines[start..end].iter().position(|line| *line == heading);
    let mut at = found.map_or(end, |n| next(start + n + 1, &["## ", "### "]));
    while lines[at - 1].is_empty() {
        at -= 1;
    }
    let mut new = Vec::new();
    if found.is_none() {
        new.extend(["", heading.as_str(), ""]);
    } else if lines[at - 1] == heading {
        new.push("");
    }
    new.extend(body.lines());
    lines.splice(at..at, new);
    Ok(lines.join("\n") + "\n")
}

/// Moves each entry to `CHANGELOG.md` and deletes its file.
pub fn run(root: &Path) -> Result<()> {
    let files = entries(root)?;
    let path = root.join("CHANGELOG.md");
    let mut changelog = std::fs::read_to_string(&path)?;
    for file in &files {
        let text = std::fs::read_to_string(file)?;
        for (section, body) in sections(&text).with_context(|| file.display().to_string())? {
            changelog = insert(&changelog, section, &body)?;
        }
    }
    std::fs::write(&path, changelog)?;
    for file in &files {
        std::fs::remove_file(file)?;
    }
    println!("moved {} entries to CHANGELOG.md", files.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHANGELOG: &str = "# Changelog\n\n## Unreleased\n\n### Added\n\n- Old.\n\n\
        ### Fixed\n\n- Bug.\n\n## 1.0\n\n### Security\n\n- Past.\n";

    #[test]
    fn an_entry_goes_to_the_end_of_its_unreleased_section() {
        let out = insert(CHANGELOG, "Added", "- New,\n  two lines.").unwrap();
        assert_eq!(
            out,
            CHANGELOG.replace("- Old.\n", "- Old.\n- New,\n  two lines.\n")
        );
    }

    #[test]
    fn a_new_section_does_not_go_to_an_older_release() {
        let out = insert(CHANGELOG, "Security", "- Hole.").unwrap();
        assert_eq!(
            out,
            CHANGELOG.replace("- Bug.\n", "- Bug.\n\n### Security\n\n- Hole.\n")
        );
    }

    #[test]
    fn an_empty_unreleased_part_takes_an_entry() {
        let out = insert("## Unreleased\n\n## 1.0\n", "Added", "- New.").unwrap();
        assert_eq!(out, "## Unreleased\n\n### Added\n\n- New.\n\n## 1.0\n");
        let out = insert("## Unreleased\n", "Added", "- New.").unwrap();
        assert_eq!(out, "## Unreleased\n\n### Added\n\n- New.\n");
        assert!(insert("## 1.0\n", "Added", "- New.").is_err());
    }

    #[test]
    fn a_bad_entry_is_an_error() {
        for bad in [
            "",
            "- No section.\n",
            "### Added\n",
            "### Added\n\nNo item.\n",
            "### Improved\n\n- Unknown section.\n",
            "## Unreleased\n\n### Added\n\n- Release heading.\n",
            "### Added\n\n- One.\n\n## 1.0\n",
        ] {
            assert!(sections(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_command_moves_the_entries_and_keeps_the_readme() {
        let root = std::env::temp_dir().join(format!("sm-changelog-{}", std::process::id()));
        let dir = root.join(DIR);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(root.join("CHANGELOG.md"), CHANGELOG).unwrap();
        std::fs::write(dir.join("README.md"), "# Rules\n").unwrap();
        std::fs::write(dir.join("b.md"), "### Added\n\n- B.\n").unwrap();
        let a = "### Fixed\n\n- A bug.\n\n### Added\n\n- A.\n";
        std::fs::write(dir.join("a.md"), a).unwrap();

        run(&root).unwrap();

        let out = std::fs::read_to_string(root.join("CHANGELOG.md")).unwrap();
        let left = entries(&root).unwrap();
        let readme = dir.join("README.md").is_file();
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(
            out,
            CHANGELOG
                .replace("- Old.\n", "- Old.\n- A.\n- B.\n")
                .replace("- Bug.\n", "- Bug.\n- A bug.\n")
        );
        assert!(left.is_empty());
        assert!(readme);
    }

    /// The entries of this repository are ready for the command.
    #[test]
    fn each_entry_is_valid() {
        for file in entries(&crate::repo_root()).unwrap() {
            assert!(
                file.extension().is_some_and(|e| e == "md"),
                "{}: an entry is a `.md` file",
                file.display()
            );
            let text = std::fs::read_to_string(&file).unwrap();
            if let Err(err) = sections(&text) {
                panic!("{}: {err:#}", file.display());
            }
        }
    }
}
