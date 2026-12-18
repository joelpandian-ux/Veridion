# Security policy

## Reporting a vulnerability

Please do not open a public issue, discussion or pull request for a security
problem.

Report it privately through GitHub: on the repository page open
**Security > Report a vulnerability**
(https://github.com/joelpandian-ux/Veridion/security/advisories/new).
Include what you found, how to reproduce it, the version or commit, and the
impact you expect.

We aim to acknowledge reports within 3 business days and to give a first
assessment within 10 business days. We will keep you informed while we fix
it and credit you in the advisory unless you prefer otherwise.

## Supported versions

| Version | Security fixes |
|---|---|
| Latest release (0.x) | Yes |
| Older releases | No; upgrade to the latest |

## Scope

In scope: the API and agent gateway (`src/`), Rego policies (`policies/`), the
web console (`console/`), the Helm chart and Dockerfiles (`deploy/`,
`Dockerfile`, `console/Dockerfile`), and the release workflow.

Out of scope: findings that need a compromised customer KMS, identity
provider or Kubernetes cluster; denial of service by volume; and reports from
automated scanners without a demonstrated impact.

## How releases are protected

- Container images are signed with Sigstore cosign (keyless, bound to this
  repository's release workflow) and ship an SPDX SBOM and build provenance.
- Images are scanned for known vulnerabilities on every release; Python and
  npm dependencies are audited in CI, and Dependabot and CodeQL run on the
  repository.
- Each customer holds its own policy-signing key. Veridion does not hold
  customer signing keys; see `docs/deploy.md`.
