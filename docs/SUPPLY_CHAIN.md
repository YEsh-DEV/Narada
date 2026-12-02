# Backend dependency and CI verification

The Python services use pip-compatible `requirements.lock` files with exact transitive versions and SHA-256 artifact hashes, generated with uv 0.13.7 for Python 3.14. Initial resolution was constrained to the existing tested environment, avoiding incidental upgrades. These locks include pytest for the same reproducible test/container environment. They are not a claim of support for every Python version allowed by pyproject.toml.

Install into a new virtual environment (never globally):

```sh
python3.14 -m venv .venv
.venv/bin/pip install --require-hashes -r apps/intelligence/requirements.lock -r apps/specialist/requirements.lock
.venv/bin/pip check
PYTHONPATH=apps/intelligence/src:apps/specialist/src .venv/bin/pytest apps/intelligence/tests apps/specialist/tests
```

Containers install the same hashes and load the application using PYTHONPATH. They do not resolve editable/build dependencies during installation. Regenerate a service lock after an intentional pyproject change, preserving existing selections as constraints; remove only a specifically approved changed pin first:

```sh
uv pip compile apps/intelligence/pyproject.toml --extra dev --python-version 3.14 --generate-hashes --constraint apps/intelligence/requirements.lock --output-file /tmp/intelligence.requirements.lock
```

Review the diff before replacing the committed lock. Repeat for specialist, then clean-install and run both suites. Re-resolution against the committed lock also checks consistency with direct requirements. A hash protects artifact integrity; it does not establish that a dependency is free of vulnerabilities.

## CI responsibilities

- Java unit/security: excludes both integration tags.
- PostgreSQL HTTP integration: a real disposable PostgreSQL 18.7 service, separate from Testcontainers. Its password is intentionally public test data usable only inside the ephemeral runner.
- PostgreSQL/RabbitMQ: the integration tag uses Docker Testcontainers; Docker failures fail the job.
- Intelligence and specialist: separate test steps using hash-locked dependencies. Protocol tests are included; deployed interoperability coverage must still be assessed from individual tests.
- Compose smoke: runs `tools/verify_compose_stack.py` with its isolated project, synthetic credentials and cleanup. It is fixture-mode infrastructure verification, not live AI qualification.
- Security: Trivy 0.69.3 checks dependencies, current-tree secrets and licenses; backend images are independently scanned, with CycloneDX SBOM artifacts retained. HIGH/CRITICAL findings fail the gate, including unfixed findings. No blanket ignore list is installed.

Workflow action SHAs were resolved directly from the official repositories' refs on 2026-12-02. They freeze the selected release code; action internals and downloadable tools still deserve review. Existing image tags remain version-pinned where available, but Python 3.14-slim and Java base tags are mutable, and the Java image installs OS Git packages from its distribution repository. Fully reproducible image digests and offline OS package snapshots are **not yet established**. Container scans assess the actual built image rather than treating a version label as security evidence.

CI copies hash locks to temporary requirements.txt files for Trivy manifest discovery; container scans independently cover installed Python packages. Secret scanning here covers the checked-out tree, not all historical Git objects. License findings require human review; automated categories do not establish legal compatibility. No new application source was copied from upstream in this change. Dependency licenses are inventoried in SBOMs; separately copied code must receive exact revision/file attribution in THIRD_PARTY_NOTICES.md.

A configured security workflow is not a completed scan. Local test/scan evidence and outstanding advisories must be recorded in the implementation ledger; no clean dependency or release-readiness claim is implied by these files.

Official references: [uv lock compilation](https://docs.astral.sh/uv/pip/compile/), [Trivy action](https://github.com/aquasecurity/trivy-action/tree/57a97c7e7821a5776cebc9bb87c984fa69cba8f1).
