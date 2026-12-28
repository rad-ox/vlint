# Support

## Documentation

- [README.md](../README.md) — build, CLI reference, policy, hook setup, and rule catalogue.
- [CONTRIBUTING.md](CONTRIBUTING.md) — repository layout, local checks, and rule development.
- [SECURITY.md](SECURITY.md) — supported versions and private vulnerability reporting.
- [CHANGELOG.md](../CHANGELOG.md) — release history.

## Offline Diagnostics

Run these commands locally without network access. Policy inspection uses
`vlint.toml` in the current repository by default.

| Command | What it shows |
| --- | --- |
| `vlint explain <rule-id>` | Rule applicability, rationale, and a fix hint |
| `vlint explain-path <rel_path>` | Why a repository-relative path is included or excluded, and which rules and overrides apply |
| `vlint check-config` | Policy validation, compiler profile, rule counts, and matched inputs |
| `vlint --list-rules --verbose` | Rule IDs, names, applicability, and contract IDs |
| `vlint --version` | Linter and parser versions |

## Getting Help

- **Bugs and rule feedback:** Use the [GitHub issue tracker](https://github.com/rad-ox/vlint/issues)
  to report bugs or rule false positives and false negatives. Include
  `vlint --version`, OS and architecture, the command, and a minimal shareable
  V or Makefile snippet and policy. For rule feedback, add the rule ID and the
  expected and actual findings.
- **Security:** Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
- **Sponsoring:** Support development through [GitHub Sponsors](https://github.com/sponsors/rad-ox).
