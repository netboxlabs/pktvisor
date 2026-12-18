#!/bin/sh
#
set -e

build() {
  echo "========================= Building pktvisor-cli ========================="
  cp -rf golang/ /src/
  # Copying this from previous build (cpp)
  cp -rf ./version.go /src/pkg/client/version.go
  cd /src
  # CGO_ENABLED=0 produces a portable static binary that runs on the glibc
  # runtime image, even though it is built on an Alpine/musl toolchain.
  # GOTOOLCHAIN=auto fetches the Go that go.mod asks for when the image's Go is
  # older; the image sets GOTOOLCHAIN=local, which fails the build instead.
  CGO_ENABLED=0 GOTOOLCHAIN=auto GOPROXY='https://proxy.golang.org|direct' GOOS=$INPUT_GOOS GOARCH=$INPUT_GOARCH go build -o pktvisor-cli cmd/pktvisor-cli/main.go
}

copy() {
  echo "========================= Copying binary ========================="
  cp -rf /src/pktvisor-cli /github/workspace/
}

build
copy
