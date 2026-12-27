# Contributing to `cspm-drift-sentinel`

Thank you for considering contributing to **cspm-drift-sentinel**! Bug reports, documentation improvements, new checks/policies, test coverage, and architectural enhancements are all welcome.

By participating in this project, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to Contribute

- **Good First Issues:** Check issues labelled [`good first issue`](https://github.com/RohitKarra/cspm-drift-sentinel/issues?q=is%3Aopen+is%3Aissue+label%3A%22good+first+issue%22) or [`help wanted`](https://github.com/RohitKarra/cspm-drift-sentinel/issues?q=is%3Aopen+is%3Aissue+label%3A%22help+wanted%22).
- **Bug Reports:** Open a [Bug Report](https://github.com/RohitKarra/cspm-drift-sentinel/issues/new?template=bug_report.yml) with reproducible steps.
- **Feature Proposals:** Open a [Feature Request](https://github.com/RohitKarra/cspm-drift-sentinel/issues/new?template=feature_request.yml) before starting large architectural changes.
- **Pull Requests:** Fork the repository, create a feature branch, and submit a PR against `main`.

## Local Development Setup

```bash
git clone https://github.com/<your-username>/cspm-drift-sentinel.git
cd cspm-drift-sentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
pip install -e .
```

## Key Codebase Areas

- `src/cspm/checks.py` — CIS-style storage & IAM security checks
- `src/cspm/providers/` — mock, AWS (`boto3`), and GCP providers
- `src/cspm/webhook/handler.py` — Kubernetes Validating Admission Webhook policies
- `src/cspm/remediation.py` — dry-run-safe Terraform PR + GitOps remediation engine
- `observability/` — Prometheus alerts, Grafana dashboard, OpenTelemetry collector config
- `tests/` — unit, webhook, remediation, and integration tests

## Running Tests & Quality Checks

Before opening a pull request, run the full local validation suite:

```bash
ruff check src tests
python -m compileall -q src tests
pytest -v
```

## Pull Request Guidelines

1. **Branch naming:** Use descriptive names such as `feat/add-azure-provider`, `fix/opa-pdb-match`, or `docs/update-quickstart`.
2. **Conventional PR titles:** PR titles are automatically validated against [Conventional Commits](https://www.conventionalcommits.org/):
   - `feat:` — new feature, check, provider, or policy
   - `fix:` — bug fix
   - `docs:` — documentation or README updates
   - `test:` — new or improved tests
   - `ci:` — GitHub Actions or automation changes
   - `refactor:` / `chore:` — internal cleanup or maintenance
3. **Keep changes focused:** One logical change per PR with accompanying unit/integration tests.
4. **Never commit credentials or real account IDs:** All fixtures, examples, and Terraform variables must use generic placeholder values. Secret scanning (`Gitleaks`) and IaC scanning (`Trivy`) run automatically on every PR.
5. **All CI checks must pass:** Unit/integration tests, CodeQL, Trivy, Gitleaks, and PR title validation run automatically.

## Questions?

Open a GitHub issue or reach out to `@RohitKarra`.
