# pktvisor - contributor & agent guide

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute, the checks every
pull request runs, and what to do when one fails.

Branch from `develop` and open pull requests against it. `master` takes only
releases (see [Releases and orb-agent](#releases-and-orb-agent)).

## Build and test locally

The agent, `pktvisord`, is C++17, built with CMake 3.24 or later and Conan 2.
From the repository root:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PROJECT_TOP_LEVEL_INCLUDES="$PWD/cmake/conan_provider.cmake"
cmake --build build -j 8
(cd build && ctest --output-on-failure)
```

- `.conanrc` makes `build/` Conan's home. The first configure creates a Conan
  profile there and builds the packages it cannot download into `build/p`,
  which takes about 10 minutes. Later configures reuse them until `build/` is
  deleted.
- On macOS, if the build then fails with `fatal error: '<header>' file not
  found` (`algorithm`, `stdio.h` and so on) and the warning
  `no such sysroot directory: 'macosx'`, delete `build/` and configure again
  with the SDK path:

  ```sh
  cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PROJECT_TOP_LEVEL_INCLUDES="$PWD/cmake/conan_provider.cmake" \
    "-DCONAN_INSTALL_ARGS=--build=missing;-c;tools.apple:sdk_path=$(xcrun --sdk macosx --show-sdk-path)"
  ```

- `ctest -N` lists the tests. Most are suites named after what they cover,
  such as `unit-tests-input-netprobe` or `unit-tests-handler-flow`. From
  `build/`, `ctest -R unit-tests-input-netprobe --output-on-failure` runs
  one. The tests that need raw sockets skip without root. Linux CI runs
  `sudo ctest`, so they run there.
- `pktvisor-cli` is the Go module under `golang/`. Configure first: the
  configure writes `golang/pkg/client/version.go`, which is not in git. Then
  run `go build ./cmd/pktvisor-cli` from `golang/`.
- The binaries are in `build/bin/`. To run `pktvisord` from a config file
  (format in [Using a Configuration File](README.md#using-a-configuration-file))
  with no interface, pass `--admin-api`, or it exits with "Nothing to do".
  Pass `--no-track` too, or it sends an anonymous usage ping once a day:

  ```sh
  build/bin/pktvisord --no-track --admin-api --config <file>
  curl -s localhost:10853/api/v1/policies/<policy>/metrics/prometheus
  ```

## Where the code lives

- `cmd/pktvisord/main.cpp` parses `pktvisord`'s flags and the keys under
  `visor.config` in its config file. A new option goes in both.
- `src/inputs/<name>/` holds the input streams. Each one captures packets,
  receives datagrams or runs probes, and emits events. `src/handlers/<name>/`
  holds the stream handlers, which attach to an input's events and sum them
  up into windowed metrics. Each directory has a README. Its tests are the
  `test_*.cpp` in it or in its `tests/` (`v1/tests` and `v2/tests` for `dns`
  and `net`).
- **netprobe:** `src/inputs/netprobe/` runs the probes, one class per test
  type: `PingProbe`, `TcpProbe`, `DnsProbe`, `DohProbe` and `HttpProbe`
  (`ping`, `tcp`, `dns`, `doh` and `http`). `src/handlers/netprobe/` turns
  their results into metrics. Suites: `unit-tests-input-netprobe` and
  `unit-tests-handler-netprobe`.
- **flow:** `src/inputs/flow/` receives and decodes sFlow (`SflowData.h`) and
  NetFlow and IPFIX (`NetflowData.h`) datagrams, with the wire formats in
  `3rd/sflow` and `3rd/netflow`. The input's `flow_type` setting picks the
  decoder. `src/handlers/flow/` aggregates the flows. Suites:
  `unit-tests-input-flow` and `unit-tests-handler-flow`.
- **OTLP export:** it runs only with `--otel` (or `otel: true` in the config
  file). It pushes OTLP/HTTP protobuf to `localhost:4318/v1/metrics` unless
  `--otel-host`, `--otel-port` or `--otel-path` say otherwise.
  - `src/OpenTelemetry.h` holds `OtelConfig` and the exporter, and
    `src/OtelTlsSettings.h` the TLS settings.
  - `src/CoreServer.cpp` connects the exporter's tick to
    `PolicyManager::opentelemetry_metrics` in `src/Policies.cpp`. That writes
    one scope per policy, named `pktvisor/<policy>` with the attribute
    `pktvisor.policy.name`.
  - Each handler (`window_opentelemetry` in `src/StreamHandler.h`) then adds
    the windows that closed since the last push. The handler's own metrics
    bucket writes the series, in its `to_opentelemetry`: for example
    `NetProbeMetricsBucket` in `src/handlers/netprobe/NetProbeStreamHandler.cpp`
    or `FlowMetricsBucket` in `src/handlers/flow/FlowStreamHandler.cpp`.
  - Tests: `src/tests/test_opentelemetry.cpp`,
    `test_opentelemetry_tls.cpp` and `test_otel_tls_settings.cpp`, in
    `unit-tests-visor-core`.

## Releases and orb-agent

orb-agent bundles `pktvisord` from the `netboxlabs/pktvisor` Alpine image. Its
Dockerfile copies `/usr/local/sbin/pktvisord`, `/geo-db` and `/iana` from it.
That image holds a static musl `pktvisord`, cross-compiled with Conan by the
Cross Compilation workflow (`build_cross.yml`), not the native build above. Its
`pktvisor (…)` checks on a pull request catch a break there.

- **A merge to `develop`:** Cross Compilation pushes `develop-alpine`, for
  amd64 and arm64. orb-agent's develop and pull request images use it, and so
  do its Makefile's local builds. They pick up the change the next time they
  build. Build-develop pushes the Ubuntu images `latest-develop` and
  `<version>-develop-<hash>`, which orb-agent does not use. If Cross
  Compilation fails, `develop-alpine` does not move.
- **An orb-agent release** uses `latest-alpine`, which only a pktvisor release
  moves. The release workflow resolves that tag to a digest once per run. So
  a change on `develop` reaches an orb-agent release only after a pktvisor
  release. When an agent change needs one, release pktvisor first.
- **A pktvisor release** is a pull request from `develop` to `master`. Merge it
  with a merge commit, not a squash, so the released `develop` commit is in
  `master`'s history and the next release pull request shows only new
  commits. The push to `master` runs Build-release. Once the tests and
  builds pass, it pushes `<version>`, `latest`, `<version>-alpine` and
  `latest-alpine`, and creates a draft GitHub release `v<version>`. Publish
  the draft by hand once its notes are written. Publishing creates the
  `v<version>` tag and posts the release to Slack. `latest-alpine` moves when
  the workflow runs, before the draft is published, so an orb-agent release
  in between ships the new pktvisor.
- **After a release**, bump `project(visor VERSION …)` in `CMakeLists.txt` on
  `develop`. The version lives only there. Build-release refuses a version
  that is already published, so the next release fails until the bump.
- **What orb-agent relies on.** A change to any of these needs a matching
  orb-agent change:
  - Its pktvisor backend (`agent/backend/pktvisor/`) runs
    `pktvisord --admin-api -p <port> --config <file>`. To export, it adds
    `--otel`, `--otel-host` and `--otel-port`, from the agent's
    `backends.common.otlp.http` URL.
  - It writes the backend's taps under `visor.taps` in that file, and its
    other settings under `visor.config`. So the tap schema, and the config
    keys `main.cpp` reads, such as `otel_path` and `otel_tls`, are part of
    the contract.
  - It manages taps and policies through `/api/v1/taps`, `/api/v1/policies`
    and `/api/v1/metrics/app`, and it parses the prefix of `pktvisord`'s log
    lines.
  - Its OTLP bridge (`agent/otlpbridge/`) finds pktvisor's series by the
    `pktvisor/<policy>` scope name and the `pktvisor.policy.name` attribute.
    It drops the `pktvisor/<input>-resources` scopes that `pktvisord` creates
    for each input.
- orb-agent documents pktvisor's inputs, handlers, policies and metrics in
  `docs/backends/pktvisor/`. A change to their settings or metrics needs a
  pull request there too.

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
  approve a minor onto a line that is out of support, such as 3.6. libcurl's
  and sentry-crashpad's recipes cap `openssl` below 4, so its major PRs would
  not resolve until those recipes move. `protobuf` majors wait there too:
  opentelemetry-cpp's recipe accepts protobuf below 7 only, so `conanfile.py`
  forces it, and before approving a major check that opentelemetry-cpp still
  builds against it.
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
