#!/usr/bin/env bash
# Download, verify and scrub the pinned Scalar API reference bundle that apigw
# serves at /docs/scalar.js (internal/apigw/docs/scalar.js, committed).
#
# 1. The npm tarball of @scalar/api-reference is downloaded from the registry and
#    must match the pinned SHA-256 (and the standalone file inside it, too).
# 2. The bundle is scrubbed for an offline, on-prem page: the host of every
#    absolute http(s) URL in it is renamed to an RFC 6761 ".invalid" name
#    (proxy.scalar.com becomes proxy-scalar-com.invalid), which never
#    resolves. The URLs stay syntactically valid, because Scalar also uses
#    some of them as parse bases (new URL(path, "https://example.com")), but
#    nothing can reach scalar.com, a CDN or a font host, even through a
#    default the page's configuration forgot. Kept as they are: XML namespace,
#    DTD and JSON Schema identifiers (www.w3.org, www.ibm.com,
#    json-schema.org), loopback (localhost, 127.0.0.1), hosts that already end
#    in .invalid, and URLs inside /*! ... */ license comments. The source-map
#    comment is dropped (the map is not vendored).
# 3. The scrubbed file must match the pinned SHA-256, so the same input always
#    gives the same committed file.
#
# Usage: scripts/docs-vendor.sh   (mise run docs-vendor)
set -euo pipefail
cd "$(dirname "$0")/.."

# Pins. Keep them in step with internal/apigw/docs/README.md.
version=1.86.1
tarball_sha256=9d4bdd05820687ae761967080154eaa74ed03685a627d43817eaee484624447e
upstream_sha256=7c604ff1531d8111ddb2a8886bf980f81dedd9ab6d485b83d2c4d0198d9ce9ce
scrubbed_sha256=71c63e2ced37a39dc5c8dbd6b6a207a7da004b58315f9aa6c47791062a3ec1ba

url="https://registry.npmjs.org/@scalar/api-reference/-/api-reference-${version}.tgz"
out=internal/apigw/docs/scalar.js

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }

echo "docs-vendor: @scalar/api-reference@${version}"
curl -fsSL --proto '=https' --max-time 300 -o "$work/scalar.tgz" "$url"
got="$(sha256 "$work/scalar.tgz")"
if [[ $got != "$tarball_sha256" ]]; then
  echo "docs-vendor: tarball sha256 mismatch: got $got, want $tarball_sha256" >&2
  exit 1
fi

mkdir "$work/x"
tar -xzf "$work/scalar.tgz" -C "$work/x" package/dist/browser/standalone.js
src="$work/x/package/dist/browser/standalone.js"
got="$(sha256 "$src")"
if [[ $got != "$upstream_sha256" ]]; then
  echo "docs-vendor: standalone.js sha256 mismatch: got $got, want $upstream_sha256" >&2
  exit 1
fi

perl -0777 -pe '
  BEGIN {
    %keep = map { $_ => 1 } qw(www.w3.org www.ibm.com json-schema.org localhost 127.0.0.1);
  }
  s{(/\*!.*?\*/)|(https?)://([A-Za-z0-9][A-Za-z0-9.-]*)((?::[0-9]+)?)}{
    if (defined $1) { $1 }
    elsif ($keep{$3} || $3 =~ /\.invalid\z/) { "$2://$3$4" }
    else { (my $h = $3) =~ tr/./-/; "$2://$h.invalid$4" }
  }gse;
  s{\n//# sourceMappingURL=[^\n]*\n?\z}{\n};
' "$src" >"$work/scalar.js"

got="$(sha256 "$work/scalar.js")"
if [[ $got != "$scrubbed_sha256" ]]; then
  echo "docs-vendor: scrubbed scalar.js sha256 mismatch: got $got, want $scrubbed_sha256" >&2
  exit 1
fi
mv "$work/scalar.js" "$out"
echo "docs-vendor: wrote $out ($got)"
