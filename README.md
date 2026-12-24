# sbom-archiver
Webhook service to archive SBOMs from Github repos.

## Releases

Versions follow `YYYY.M.N` and are managed with [bumpver](https://github.com/mbarkhau/bumpver).
To release, run on an up-to-date `main` branch:

```bash
pip install bumpver
bumpver update
```

This bumps the version in `pyproject.toml`, commits, tags and pushes. The pushed tag triggers
`.github/workflows/release.yml`, which creates the GitHub release. Renovate in df-salt picks up
new releases and opens a pull request to deploy them.
