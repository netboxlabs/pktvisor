# pktvisor - contributor & agent guide

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute, the checks every
pull request runs, and what to do when one fails.

## Dependency updates

Dependency updates arrive as pull requests from the central Renovate, which runs
from `netboxlabs/renovate` (every 3 hours on weekdays, opening PRs before 04:00 UTC)
and reads [`renovate.json5`](renovate.json5). There is no Renovate workflow in this
repo. Dependabot stays on for security alerts only.

- It covers the Conan packages in `conanfile.py`, the Go module under `golang/`,
  the Dockerfiles, the Elastic example's compose file and the GitHub Actions
  pins. Its Conan manager skips a package whose name has a dot: `docopt.cpp`
  is updated by hand.
- Grouped PRs: Conan patch updates, non-major Go, non-major Docker, and
  non-major GitHub Actions. Conan minor and major updates, and the TLS and
  network libraries (`openssl`, `libcurl`, `libnghttp2`, `libpcap`), get one
  PR per package. Elasticsearch and Kibana in the Elastic example normally
  share one PR, majors included.
- `openssl` stays on its LTS line, 3.5: its patches open as usual, and a minor
  or major update waits for approval on the Dependency Dashboard. Do not
  approve a minor onto a line that is out of support, such as 3.6. `protobuf`
  majors wait there too. Other recipes cap them (`openssl` below 4, `protobuf`
  below 7), so their major PRs would not resolve until the recipes move.
- The `go` line in `golang/go.mod` and the `golang` images update in separate
  PRs. The CLI builds set `GOTOOLCHAIN=auto`, so when `go.mod` is ahead they
  download the Go it names instead of failing.
- A new release is held for 7 days before a PR opens. Security fixes skip that wait.
  Conan updates open as soon as ConanCenter serves them, as Renovate gets no
  release dates for them.
- Nothing automerges. A Conan or base-image bump can pass CI and still change the
  shipped binary, so review a Renovate PR like any other and run the build and
  test checks listed in CONTRIBUTING.md.
- The Dependency Dashboard issue lists every pending update. To run Renovate now,
  start the **Renovate** workflow in `netboxlabs/renovate` with `repository` set
  to `netboxlabs/pktvisor`.
- The Conan packages are not in GitHub's dependency graph, so the Dependency
  Review check does not see them. Renovate is the only automated source of Conan
  updates, and no security PR comes for them.
- Renovate looks Conan versions up on ConanCenter itself (`registryUrls` in
  `renovate.json5`). Left to its default, it reads conan-center-index's
  `config.yml`, which drops older versions: a pin on one is skipped without a
  warning and never updated.
