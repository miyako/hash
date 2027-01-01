// Package hash exposes the version embedded from the authoritative root plist.
package hash

import (
	_ "embed"
	"regexp"
)

//go:embed Info.plist
var manifest []byte

var plistVersion = regexp.MustCompile(`(?s)<key>CFBundleShortVersionString</key>\s*<string>([0-9]+\.[0-9]+\.[0-9]+)</string>`)

// Version returns the component version compiled into this binary.
func Version() string {
	match := plistVersion.FindSubmatch(manifest)
	if len(match) != 2 {
		panic("Info.plist requires a numeric CFBundleShortVersionString")
	}
	return string(match[1])
}
