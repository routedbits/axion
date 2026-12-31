package packages

import (
	"debug/buildinfo"
	"encoding/json"
	"net/url"
	"os"
	"strings"
)

// The bill of materials follows CycloneDX, which scanners read.
type bom struct {
	Format     string      `json:"bomFormat"`
	Spec       string      `json:"specVersion"`
	Version    int         `json:"version"`
	Metadata   metadata    `json:"metadata"`
	Components []component `json:"components"`
}

type metadata struct {
	Component component `json:"component"`
}

type component struct {
	Type     string    `json:"type"`
	Name     string    `json:"name"`
	Version  string    `json:"version"`
	PURL     string    `json:"purl,omitempty"`
	Licenses []license `json:"licenses,omitempty"`
	Pedigree *pedigree `json:"pedigree,omitempty"`
}

// pedigree tells how a component differs from the original.
type pedigree struct {
	Patches []patch `json:"patches"`
}

type patch struct {
	Type string `json:"type"`
	Diff diff   `json:"diff"`
}

type diff struct {
	Text attachment `json:"text"`
}

type attachment struct {
	Content string `json:"content"`
}

type license struct {
	Expression string `json:"expression"`
}

// Component is a part of the running system.
type Component struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Kind    string `json:"kind"` // alpine or go
	License string `json:"license,omitempty"`
	Patched bool   `json:"patched,omitempty"` // by us
}

// WriteBOM lists packages, and what the Go program consists of. Patches are ours,
// by the name of the package.
func WriteBOM(file, version, release, program string, l []Package, patches map[string][]string) error {
	b := bom{Format: "CycloneDX", Spec: "1.6", Version: 1, Metadata: metadata{component{Type: "operating-system", Name: "axion", Version: version}}}
	for _, p := range l {
		q := url.Values{"arch": {arch}, "distro": {"alpine-" + strings.TrimPrefix(release, "v")}, "upstream": {p.Origin}}
		c := component{Type: "library", Name: p.Name, Version: p.Version, PURL: "pkg:apk/alpine/" + p.Name + "@" + p.Version + "?" + q.Encode()}
		if p.License != "unknown" {
			c.Licenses = []license{{p.License}}
		}
		for _, text := range patches[p.Name] {
			if c.Pedigree == nil {
				c.Pedigree = &pedigree{}
			}
			c.Pedigree.Patches = append(c.Pedigree.Patches, patch{Type: "unofficial", Diff: diff{attachment{text}}})
		}
		b.Components = append(b.Components, c)
	}
	info, err := buildinfo.ReadFile(program)
	if err != nil {
		return err
	}
	add := func(name, version string) {
		b.Components = append(b.Components, component{Type: "library", Name: name, Version: version, PURL: "pkg:golang/" + name + "@" + version})
	}
	goVersion, _, _ := strings.Cut(strings.TrimPrefix(info.GoVersion, "go"), " ")
	add("stdlib", goVersion)
	for _, m := range info.Deps {
		if m.Replace != nil {
			m = m.Replace
		}
		add(m.Path, m.Version)
	}
	out, err := json.MarshalIndent(b, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(file, append(out, '\n'), 0o644)
}

// ReadBOM returns the components in a file of WriteBOM.
func ReadBOM(file string) ([]Component, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var b bom
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	out := []Component{}
	for _, c := range b.Components {
		x := Component{Name: c.Name, Version: c.Version, Kind: "alpine", Patched: c.Pedigree != nil}
		if strings.HasPrefix(c.PURL, "pkg:golang/") {
			x.Kind = "go"
		}
		if len(c.Licenses) > 0 {
			x.License = c.Licenses[0].Expression
		}
		out = append(out, x)
	}
	return out, nil
}
