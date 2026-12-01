#!/bin/sh
# Build static sshmcp binaries for linux/amd64 and linux/arm64 into ./dist
set -eu
cd "$(dirname "$0")"
VERSION="${VERSION:-0.1.2}"
go mod tidy
mkdir -p dist
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath \
    -ldflags "-s -w -X main.version=$VERSION" -o "dist/sshmcp-linux-$arch" .
  echo "built dist/sshmcp-linux-$arch"
done
