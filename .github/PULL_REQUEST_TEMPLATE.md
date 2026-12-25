## Summary

Describe the feature, bug fix, or security rule added in this PR.

## Checklist

- [ ] `make all` passes locally (`go vet`, `go test -race`, `rules validate --strict`, self-scan 100/100 Grade A)
- [ ] New rules include bilingual English & Chinese metadata (`name_zh`, `description_zh`, `summary_zh`)
- [ ] New detectors include both **vulnerable** and **benign** test cases preserving **0% False Positive Rate**
- [ ] Documentation updated (`README.md` / `README_CN.md` / `docs/RULE_DSL.md`) where relevant
