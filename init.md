# Nosh setup

Use `nosh install` for host installation and `nosh setup` for all project and host
configuration. The old Config dashboard and Init wizard have been removed.

```sh
cd /path/to/project
nosh setup
```

Configure Build / CI, Development, and Runtime, then save. Choose Start DEV or run
`nosh` in the project to use the saved Development workload.

- [Project setup and execution](docs/nosh-setup.md)
- [Host settings, audits, portable settings, and CI](docs/nosh-repository-config.md)
- [Policy review and activation](docs/nosh-policy-review.md)
- [Tool history and policy](docs/nosh-tool-policy.md)
- [Container image outputs](docs/nosh-image-build.md)

Host setup offers networking checks, review-pool configuration, signing setup,
backend diagnostics, and installation actions. Policy review and activation remain
explicit actions. A saved setting is not evidence of an active policy.
