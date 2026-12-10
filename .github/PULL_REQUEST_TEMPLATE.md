## Summary & linked issue

<!-- Explain what changed and why. Link related issues (e.g. Fixes #123) and call out any intentional behaviour changes. -->

## Affected surface

- [ ] CLI (`cmd/vlint`)
- [ ] Config & Rule Catalogue (`vlint/config`)
- [ ] Engine, Baseline & Formatters (`vlint/engine`)
- [ ] Rules (`vlint/rules`)
- [ ] Build, Scripts & CI (`Makefile`, `scripts/`, `.github/`)
- [ ] DRIFT Contracts (`.drift/`)
- [ ] Documentation (`*.md`)

## Engineering & Compatibility Checklist

- [ ] Zero external runtime dependencies preserved (`v.mod`).
- [ ] Fail-closed policy handling and explicit `VL000` and `VL-E001` through `VL-E005` diagnostics preserved.
- [ ] Manual-memory safety under `-gc none` verified: no leaked temporaries, use-after-free, or out-of-bounds access in the changed paths; `make lsan` passed.
- [ ] Public compatibility checked: CLI flags and exit codes, JSON/SARIF schemas, and `vlint.toml` and baseline formats.
- [ ] Rule catalogue and docs updated where applicable: `vlint --list-rules --markdown` matches `README.md`, and `vlint explain <rule-id>` (e.g. `vlint explain mem-loop-alloc`) reflects changed rules.

## Local validation

<!-- Summarize actual results, link CI or applicable DRIFT evidence, and explain checks skipped or not applicable. -->

```bash
make fmt
make vet
make test-unit
make build PROD=1
make self-lint
make lsan
make bridge-provenance
# When the DRIFT CLI is available:
make check
```

## License

- [ ] I confirm that this contribution is submitted under the MIT License as set out in [`LICENSE`](../LICENSE) and [`CONTRIBUTING.md`](../CONTRIBUTING.md).
