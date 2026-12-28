#!/usr/bin/env bash
# Regenerates NOTICE from the third-party dependencies of every platform the
# release ships (see .goreleaser.yaml). go-licenses only sees the packages
# built for one GOOS, and some dependencies are platform-specific (mousetrap on
# Windows), so each platform is reported separately and the sections are merged,
# one per package, sorted by name.
#
# From datumctl's script of the same name. This one also fails on an unknown
# license, and adds the last part.
set -euo pipefail

GO_LICENSES_VERSION=v1.6.0
PLATFORMS=(linux darwin windows)

cd "$(dirname "$0")/../.."

export LC_ALL=C # the same order everywhere

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Build go-licenses for the host; GOOS below applies to the report only.
# Pin the build to the toolchain this module selects: "go install pkg@version"
# ignores the local go.mod, so on a machine whose system Go is older than the
# module's toolchain line it would build go-licenses with that older Go, whose
# idea of GOROOT differs and makes every standard-library package fail with
# "does not have module info".
GOTOOLCHAIN="$(go env GOVERSION)" GOBIN="$tmp/bin" go install "github.com/google/go-licenses@${GO_LICENSES_VERSION}"

mkdir "$tmp/sections"
for goos in "${PLATFORMS[@]}"; do
  GOOS="$goos" CGO_ENABLED=0 "$tmp/bin/go-licenses" report ./... \
    --ignore go.miloapis.com/identity \
    --template scripts/licenses/notice.tmpl 2>"$tmp/$goos.log" |
    awk -v dir="$tmp/sections" '
      /^```$/ { fence = !fence }
      !fence && /^## / {
        name = substr($0, 4)
        gsub("/", "%", name)
        out = dir "/" name
        printf "" > out
      }
      out != "" { print >> out }
    '
done

# The fence toggle above assumes no license text contains a standalone ```
# line. Verify each section held together before trusting the merge: one
# name, matching the header, and fences that closed in pairs. A desynced
# section fails loudly here instead of corrupting NOTICE silently.
verify_section() {
  awk '
    NR == 1 {
      if ($0 !~ /^## /) { err = "missing \"## name\" header" }
      else { header_name = substr($0, 4) }
    }
    NR == 2 && $0 != "" { if (err == "") err = "missing blank line after header" }
    NR == 3 {
      if ($0 !~ /^\* Name: /) { if (err == "") err = "missing \"* Name:\" line" }
      else {
        name_line = substr($0, 9)
        if (name_line != header_name) {
          if (err == "") err = "name mismatch: header \"" header_name "\" vs \"" name_line "\""
        }
      }
    }
    /^\* Name: / { name_count++ }
    /^```$/ { fence_count++ }
    END {
      if (err == "") {
        if (name_count != 1) err = "expected exactly one \"* Name:\" line, found " name_count
        else if (fence_count % 2 != 0) err = "odd number of ``` fence lines (" fence_count ")"
      }
      if (err != "") { print err; exit 1 }
    }
  ' "$1"
}

for section in "$tmp"/sections/*; do
  if ! err=$(verify_section "$section"); then
    echo "error: malformed license section for $(basename "$section"): $err" >&2
    exit 1
  fi
done

# Each section ends with a blank line from the template.
find "$tmp/sections" -type f | sort -f | xargs cat > "$tmp/NOTICE"

# Stop if go-licenses could not find or name a license. NOTICE is written only at
# the end, so the last good one stays.
if grep -B 4 '^\* License: Unknown$' "$tmp/NOTICE" >&2 || grep -h 'Failed to find license' "$tmp"/*.log >&2; then
  echo "error: a package has no known license" >&2
  exit 1
fi

# go-licenses reports one license file for each package. Add what it leaves out:
# the NOTICE files of the modules built in, any second license file beside
# LICENSE, and Go's own license, since every binary holds its standard library.
#
# datumctl's NOTICE is left out: it lists what all of datumctl uses, and the
# modules that reach this plugin through it have sections of their own above.
extra() {
  if grep -q '^```$' "$2"; then
    echo "error: $2 contains a fence line" >&2
    return 1
  fi
  printf '## %s\n\n```\n%s\n```\n\n' "$1" "$(cat "$2")"
}

for goos in "${PLATFORMS[@]}"; do
  GOOS="$goos" CGO_ENABLED=0 go list -deps \
    -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./...
done | sort -u > "$tmp/modules"

while read -r module dir; do
  for file in "$dir"/NOTICE* "$dir"/LICENSE.*; do
    [[ -f $file ]] || continue
    name=$(basename "$file")
    [[ $module == go.datum.net/datumctl && $name == NOTICE ]] && continue
    [[ $name == LICENSE.* && ! -f $dir/LICENSE ]] && continue
    extra "$module: $name" "$file"
  done
done < "$tmp/modules" >> "$tmp/NOTICE"

extra "Go standard library" "$(go env GOROOT)/LICENSE" >> "$tmp/NOTICE"

cat "$tmp/NOTICE" > NOTICE
