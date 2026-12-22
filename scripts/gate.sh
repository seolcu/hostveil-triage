#!/usr/bin/env bash
# Run every CI check and name each one that fails.
set -uo pipefail

LINT_VERSION=2.12.2

cd "$(dirname "$0")/.." || exit 1

results=$(mktemp -d) || exit 1
trap 'rm -rf "$results"' EXIT

step() {
    local name=$1
    shift
    local out start=$SECONDS
    if out=$("$@" 2>&1); then
        printf 'ok   %s (%ds)\n' "$name" $(( SECONDS - start ))
    else
        # One printf, so output from another lane cannot land inside it.
        printf '%s\n' "FAIL $name
$(printf '%s\n' "$out" | tail -20 | sed 's/^/     /')"
        : >"$results/$name"
    fi
}

gofmt_clean() {
    local unformatted
    unformatted=$(gofmt -l .)
    [[ -z $unformatted ]] || { printf '%s\n' "$unformatted"; return 1; }
}

lint() {
    local goos goarch cache dir tmp archive base expected actual
    goos=$(go env GOOS) || return 1
    goarch=$(go env GOARCH) || return 1
    cache=${XDG_CACHE_HOME:-$HOME/.cache}/hostveil
    dir=$cache/golangci-lint-$LINT_VERSION-$goos-$goarch
    if [[ ! -x $dir/golangci-lint ]]; then
        mkdir -p "$cache" || return 1
        tmp=$(mktemp -d "$cache/.golangci-lint-XXXXXX") || return 1
        archive="golangci-lint-$LINT_VERSION-$goos-$goarch.tar.gz"
        base="https://github.com/golangci/golangci-lint/releases/download/v$LINT_VERSION"
        if ! curl -fsSL --proto '=https' --tlsv1.2 "$base/$archive" -o "$tmp/$archive" ||
            ! curl -fsSL --proto '=https' --tlsv1.2 "$base/golangci-lint-$LINT_VERSION-checksums.txt" -o "$tmp/checksums.txt"; then
            rm -rf "$tmp"
            return 1
        fi
        expected=$(awk -v f="$archive" 'NF == 2 && ($2 == f || $2 == "*" f) { print tolower($1) }' "$tmp/checksums.txt")
        if [[ -z $expected ]] || [[ $(printf '%s\n' "$expected" | wc -l | tr -d ' ') -ne 1 ]]; then
            printf 'golangci-lint checksum entry missing or ambiguous for %s\n' "$archive" >&2
            rm -rf "$tmp"
            return 1
        fi
        if command -v sha256sum >/dev/null 2>&1; then
            actual=$(sha256sum "$tmp/$archive" | awk '{print tolower($1)}')
        elif command -v shasum >/dev/null 2>&1; then
            actual=$(shasum -a 256 "$tmp/$archive" | awk '{print tolower($1)}')
        else
            printf 'no sha256 tool available to verify %s\n' "$archive" >&2
            rm -rf "$tmp"
            return 1
        fi
        if [[ $expected != "$actual" ]]; then
            printf 'golangci-lint checksum mismatch for %s\n' "$archive" >&2
            rm -rf "$tmp"
            return 1
        fi
        if ! tar xzf "$tmp/$archive" -C "$tmp" || [[ ! -x $tmp/golangci-lint-$LINT_VERSION-$goos-$goarch/golangci-lint ]]; then
            rm -rf "$tmp"
            return 1
        fi
        rm -rf "$dir"
        if ! mv "$tmp/golangci-lint-$LINT_VERSION-$goos-$goarch" "$dir"; then
            rm -rf "$tmp"
            return 1
        fi
        rm -rf "$tmp"
    fi
    "$dir/golangci-lint" run ./...
}

scripts_clean() {
    shellcheck lab/*.sh scripts/*.sh && python3 -m compileall -q lab
}

cross_compile() {
    GOOS=darwin GOARCH=arm64 go build ./... && GOOS=linux GOARCH=arm64 go build ./...
}

step build go build ./...
step gofmt gofmt_clean
{ step race go test -race ./...; step cross-compile cross_compile; step scripts scripts_clean; } &
{ step vet go vet ./...; step lint lint; step govulncheck go run golang.org/x/vuln/cmd/govulncheck@v1.6.0 ./...; } &
wait

if [[ -n $(ls -A "$results") ]]; then
    printf '\nfailed: %s\n' "$(cd "$results" && echo *)"
    exit 1
fi
printf '\nall steps passed\n'
