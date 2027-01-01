package hash

import (
	"encoding/json"
	"os"
	"regexp"
	"testing"
)

func TestVersionMatchesPlistAndPackageManifest(t *testing.T) {
	data, err := os.ReadFile("Info.plist")
	if err != nil {
		t.Fatal(err)
	}
	match := plistVersion.FindSubmatch(data)
	if len(match) != 2 || Version() != string(match[1]) {
		t.Fatalf("embedded version %q differs from Info.plist", Version())
	}
	packageData, err := os.ReadFile("package.json")
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(packageData, &metadata); err != nil {
		t.Fatal(err)
	}
	if matched, _ := regexp.MatchString(`^[0-9]+\.[0-9]+\.[0-9]+$`, metadata.Version); !matched || Version() != metadata.Version {
		t.Fatalf("embedded version %q differs from package.json %q", Version(), metadata.Version)
	}
}
