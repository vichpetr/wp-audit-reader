#!/usr/bin/env bash
# Builds the release ZIP and its checksums from the committed tree (HEAD).
#
# Usage: bin/build-release.sh [version]
#   With a version (release): it must equal the plugin header, WPAR_VERSION and a CHANGELOG section.
#   Without (CI packaging check): the header version is used and the CHANGELOG is not required.
#
# Output in dist/: wp-audit-reader-<version>.zip, .zip.sha256, checksums.txt (one "sha256  path" line per file,
# sorted bytewise) and tree-hash.txt (sha256 of checksums.txt, the value self_check reports from the live site).
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

HEADER_VERSION=$(sed -n 's/^ \* Version: *//p' wp-audit-reader.php | head -1)
CONST_VERSION=$(sed -n "s/^define( 'WPAR_VERSION', '\(.*\)' );/\1/p" wp-audit-reader.php | head -1)
VERSION="${1:-$HEADER_VERSION}"

[ "$HEADER_VERSION" = "$VERSION" ] || { echo "Plugin header version '$HEADER_VERSION' != '$VERSION'" >&2; exit 1; }
[ "$CONST_VERSION" = "$VERSION" ] || { echo "WPAR_VERSION '$CONST_VERSION' != '$VERSION'" >&2; exit 1; }
if [ -n "${1:-}" ]; then
	grep -q "^## \[$VERSION\]" CHANGELOG.md || { echo "CHANGELOG.md has no section for $VERSION" >&2; exit 1; }
fi

rm -rf dist
mkdir -p dist/stage
git archive --format=tar --prefix=wp-audit-reader/ HEAD | tar -x -C dist/stage

# The package must hold no development files, repository metadata or secrets.
FORBIDDEN=$(cd dist/stage && find . \( -name '.git*' -o -name '.env*' -o -name '*.pem' -o -name '*.key' -o -name 'node_modules' -o -name 'vendor' -o -name 'tests' -o -name '.github' -o -name 'composer.*' -o -name 'CLAUDE.md' -o -name 'AGENTS.md' \) -print)
if [ -n "$FORBIDDEN" ]; then
	echo "Forbidden files in the package:" >&2
	echo "$FORBIDDEN" >&2
	exit 1
fi
if grep -rIlE 'BEGIN [A-Z ]*PRIVATE KEY' dist/stage >/dev/null 2>&1; then
	echo "A private key is present in the package" >&2
	exit 1
fi

(cd dist/stage/wp-audit-reader && find . -type f | LC_ALL=C sort | sed 's|^\./||' | while IFS= read -r file; do
	printf '%s  %s\n' "$(sha256 "$file")" "$file"
done) > dist/checksums.txt
sha256 dist/checksums.txt > dist/tree-hash.txt

ZIP="wp-audit-reader-$VERSION.zip"
(cd dist/stage && zip -X -q -r "../$ZIP" wp-audit-reader)
printf '%s  %s\n' "$(sha256 "dist/$ZIP")" "$ZIP" > "dist/$ZIP.sha256"
rm -rf dist/stage

echo "Built dist/$ZIP"
cat "dist/$ZIP.sha256"
echo "tree-hash $(cat dist/tree-hash.txt)"
