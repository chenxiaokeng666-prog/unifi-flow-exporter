// Package version exposes the build version of the exporter.
package version

// version is set at build time with
// -ldflags "-X github.com/faradayfan/unifi-flow-exporter/internal/version.version=1.2.3".
var version = "dev"

// String returns the build version, or "dev" for an unversioned build.
func String() string {
	return version
}
