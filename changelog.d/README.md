# Changelog entries

Each pull request that changes a crate for its users adds one file here.
Do not write in `CHANGELOG.md`: parallel branches then change the same
lines, and each merge makes a conflict in the other pull requests.

Name the file after the change, for example `aws-get-write-action.md`. It
holds one or more sections with the headings of `CHANGELOG.md`:

```markdown
### Security

- **A grant refuses an AWS write action that comes as a `GET`.** What
  changed, and what a user must do. (#266)
```

The headings are `### Breaking changes`, `### Added`, `### Changed`,
`### Fixed`, `### Security` and `### Upgrade`. The xtask tests fail on
another heading.

Before a release, `cargo xtask changelog` moves the entries to the
"Unreleased" part of `CHANGELOG.md` and deletes the files. Do not run it in
a feature branch.
