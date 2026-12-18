// Package docs holds the files behind apigw's API reference: the OpenAPI
// document (generated, with the integration guide merged in) and the vendored
// Scalar bundle that renders it. See README.md for where each comes from.
package docs

import "embed"

// OpenAPIYAML and OpenAPIJSON are the same OpenAPI 3.1 document. They are
// written by `mise run generate` (specmerge) and must not be edited by hand.
var (
	//go:embed openapi.yaml
	OpenAPIYAML []byte
	//go:embed openapi.json
	OpenAPIJSON []byte
)

// ScalarJS is the standalone @scalar/api-reference bundle, scrubbed of every
// external origin by scripts/docs-vendor.sh.
//
//go:embed scalar.js
var ScalarJS []byte

// Images holds the diagrams copied from docs/api/img/ by `mise run generate`.
// They are embedded so the gateway serves them without reading the source tree.
//
//go:embed img/*.svg
var Images embed.FS

// ScalarVersion is the vendored @scalar/api-reference release.
const ScalarVersion = "1.86.1"
