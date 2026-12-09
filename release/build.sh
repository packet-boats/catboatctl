#!/bin/sh
# Copyright 2026 Packet Boats
# SPDX-License-Identifier: Apache-2.0
#
# Release archives of catboatctl, built so that the same commit gives the same bytes.
#
#   release/build.sh -v VERSION [-o OUT] [-p "linux/amd64 linux/arm64 darwin/amd64 darwin/arm64"]
#
# For each platform this builds catboatctl with VERSION and writes
# OUT/catboatctl-VERSION-OS-ARCH.tar.gz holding catboatctl-VERSION-OS-ARCH/
# with the binary, LICENSE, NOTICE and THIRD_PARTY_NOTICES. Each
# archive's SHA-256 is added to
# OUT/SHA256SUMS (OUT is dist/ by default).
#
# What makes it repeatable: the Go toolchain named in go.mod (fetched by the
# go command if this one differs), no cgo, -trimpath, no VCS stamp, symbol
# table or build ID, GOWORK off, and archives with sorted names, owner 0,
# fixed modes and every time set to SOURCE_DATE_EPOCH, which defaults to the
# commit time of HEAD. The same commit and VERSION give the same archives.
#
# Needs git, GNU tar (gtar on macOS), gzip and sha256sum or shasum.
set -eu

HERE=$(cd "$(dirname "$0")/.." && pwd)
VERSION="" OUT=dist PLATFORMS="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64"
while getopts v:o:p: opt; do
	case $opt in
	v) VERSION=$OPTARG ;;
	o) OUT=$OPTARG ;;
	p) PLATFORMS=$OPTARG ;;
	*) exit 2 ;;
	esac
done
die() { echo "build.sh: $*" >&2; exit 1; }
[ -n "$VERSION" ] || die "-v VERSION is required, for example -v 1.0.0-alpha.1"
case $VERSION in v*) die "give the version without the v: ${VERSION#v}" ;; esac

TAR=tar
command -v gtar >/dev/null 2>&1 && TAR=gtar
$TAR --version 2>/dev/null | grep -q 'GNU tar' || die "GNU tar is required (gtar on macOS)"
if command -v sha256sum >/dev/null 2>&1; then SHA="sha256sum"; else SHA="shasum -a 256"; fi

: "${SOURCE_DATE_EPOCH:=$(git -C "$HERE" log -1 --format=%ct)}"
TOOLCHAIN=$(sed -n 's/^toolchain //p' "$HERE/go.mod")
[ -n "$TOOLCHAIN" ] || die "go.mod names no toolchain"
export GOTOOLCHAIN=$TOOLCHAIN GOWORK=off CGO_ENABLED=0 GOFLAGS=-mod=readonly GOAMD64=v1 GOARM64=v8.0 SOURCE_DATE_EPOCH

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
umask 022

for p in $PLATFORMS; do
	os=${p%/*} arch=${p#*/}
	name=catboatctl-$VERSION-$os-$arch
	d=$W/$name
	mkdir -p "$d"
	(cd "$HERE" && GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=false \
		-ldflags "-s -w -buildid= -X main.version=$VERSION" -o "$d/catboatctl" ./cmd/catboatctl)
	cp "$HERE/LICENSE" "$HERE/NOTICE" "$HERE/THIRD_PARTY_NOTICES" "$d/"
	chmod 755 "$d/catboatctl"
	$TAR -C "$W" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH" \
		--mode=u+rw,go+r,go-w --format=gnu -cf - "$name" | gzip -n >"$OUT/$name.tar.gz"
	(cd "$OUT" && { grep -v " $name.tar.gz\$" SHA256SUMS 2>/dev/null || true; } && $SHA "$name.tar.gz") >"$OUT/SHA256SUMS.new"
	mv "$OUT/SHA256SUMS.new" "$OUT/SHA256SUMS"
	echo "$OUT/$name.tar.gz"
done
