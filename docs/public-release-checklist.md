# Public release readiness

This checklist is a release gate, not evidence that checks have already passed. Do not tag or publish a release before maintainer approval.

For CK MCP v0.7.1, see the [v0.7.1 release notes](releases/v0.7.1.md), the [NAS deployment management runbook](nas-deployment-management.md), the [NAS acceptance criteria](nas-qualification.md) and the [changelog](../CHANGELOG.md). The v0.7.1 release candidate has passed the project's local qualification (targeted write-client regression tests and the complete offline suite) and the separately approved M6.5-C DSM activation and acceptance recorded in the release notes. Public release still requires maintainer approval and a green CI run on the reviewed commit.

- [ ] Confirm copyright ownership and the chosen license, including rights to existing contributions and copied or vendored material; retain required third-party notices.
- [ ] Review dependency licenses and distribution requirements.
- [ ] Scan tracked files and Git history, including relevant branches and tags, for secrets with an established scanner. Review findings privately; revoke and rotate exposed credentials. Deletion alone is insufficient.
- [ ] Inspect documentation, examples, logs, fixtures and deployment records for private hostnames, identifiers, private paths, credentials and personal information.
- [ ] Run the complete offline Python 3.14.11 pytest suite and check GitHub Actions CI.
- [ ] Verify installation from a clean checkout in a disposable environment without production volumes, live credentials or paid provider calls.
- [ ] Review the README, contribution instructions, security reporting policy, dependency versions and known limitations.
- [ ] Select the exact reviewed commit and release version. Prepare factual release notes and obtain approval before tagging or publishing.
- [ ] Record test results, reviewed revision and remaining blockers. Do not claim independent users, guaranteed security or measured savings without evidence.

Documentation-only changes do not require a production deployment. This checklist does not authorize NAS operations or provider calls.
