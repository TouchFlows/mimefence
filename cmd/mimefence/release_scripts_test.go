package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func releaseScript(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join("..", "..", "packaging", "release", name)
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func runReleaseScript(t *testing.T, env []string, name string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{releaseScript(t, name)}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return string(out), exitErr.ExitCode()
	}
	t.Fatalf("run %s: %v", name, err)
	return "", 0
}

func TestLicenceCheckIDs(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"apache2", "Apache License\nVersion 2.0, January 2004\n", "Apache-2.0"},
		{"agpl", "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3\n", "AGPL-3.0"},
		{"lgpl", "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1\n", "LGPL"},
		{"gpl", "GNU GENERAL PUBLIC LICENSE\nVersion 3\n", "GPL"},
		{"mpl", "Mozilla Public License Version 2.0\n", "MPL-2.0"},
		{"mit", "Permission is hereby granted, free of charge, to any person obtaining a copy\n", "MIT"},
		{"bsd2", "Redistribution and use in source and binary forms, with or without modification, are permitted\n", "BSD-2-Clause"},
		{"bsd3", "Redistribution and use in source and binary forms, with or without modification, are permitted\nNeither the name of the copyright holder nor the names of its contributors\n", "BSD-3-Clause"},
		{"isc", "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.\n", "ISC"},
		{"0bsd", "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted.\nTHE SOFTWARE IS PROVIDED \"AS IS\"\n", "0BSD"},
		{"modelcard", "---\nlicense: apache-2.0\nlanguage:\n  - en\n---\n# Model\n", "Apache-2.0"},
		{"unknown", "All rights reserved.\n", "unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "LICENSE")
			if err := os.WriteFile(path, []byte(tc.text), 0o600); err != nil {
				t.Fatal(err)
			}
			out, code := runReleaseScript(t, nil, "licence-check.sh", "--id", path)
			if code != 0 {
				t.Fatalf("exit = %d, output = %s", code, out)
			}
			if got := strings.TrimSpace(out); got != tc.want {
				t.Fatalf("id = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuildIsReproducible(t *testing.T) {
	out, code := runReleaseScript(t, nil, "reproducible-check.sh", "v0.0.0-test")
	if code != 0 {
		t.Fatalf("reproducible-check.sh exit = %d, output = %s", code, out)
	}
	if !strings.Contains(out, "OK:") {
		t.Fatalf("reproducible-check.sh output = %s, want OK", out)
	}
}

func TestSignedRelease(t *testing.T) {
	out, code := runReleaseScript(t, nil, "signed-release-check.sh", "v0.0.0-test")
	if code != 0 {
		t.Fatalf("signed-release-check.sh exit = %d, output = %s", code, out)
	}
	if !strings.Contains(out, "OK:") {
		t.Fatalf("signed-release-check.sh output = %s, want OK", out)
	}
}

func TestSBOMListsExternalComponents(t *testing.T) {
	out := filepath.Join(t.TempDir(), "mimefence.cdx.json")
	env := []string{"SOURCE_DATE_EPOCH=1700000000"}
	if res, code := runReleaseScript(t, env, "sbom.sh", "v9.9.9", out); code != 0 {
		t.Fatalf("sbom.sh exit = %d, output = %s", code, res)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}

	var bom struct {
		BomFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Component struct {
				BomRef   string `json:"bom-ref"`
				Licenses []struct {
					License struct {
						ID string `json:"id"`
					} `json:"license"`
				} `json:"licenses"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			BomRef   string `json:"bom-ref"`
			Name     string `json:"name"`
			PURL     string `json:"purl"`
			Licenses []struct {
				License struct {
					ID string `json:"id"`
				} `json:"license"`
			} `json:"licenses"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatalf("parse SBOM: %v\n%s", err, raw)
	}
	if bom.BomFormat != "CycloneDX" || bom.SpecVersion != "1.5" {
		t.Fatalf("format = %s %s, want CycloneDX 1.5", bom.BomFormat, bom.SpecVersion)
	}
	if len(bom.Metadata.Component.Licenses) != 1 || bom.Metadata.Component.Licenses[0].License.ID != "Apache-2.0" {
		t.Fatalf("project licences = %+v, want Apache-2.0", bom.Metadata.Component.Licenses)
	}

	want := map[string]string{
		"Go standard library": "BSD-3-Clause",
		"golang.org/x/text":   "BSD-3-Clause",
		"Fortress-XS":         "Apache-2.0",
		"onnxruntime":         "MIT",
	}
	refs := map[string]string{}
	for _, c := range bom.Components {
		lic, ok := want[c.Name]
		if !ok {
			t.Fatalf("unexpected component %q", c.Name)
		}
		if len(c.Licenses) != 1 || c.Licenses[0].License.ID != lic {
			t.Fatalf("component %q licences = %+v, want %s", c.Name, c.Licenses, lic)
		}
		refs[c.Name] = c.BomRef
	}
	if len(refs) != len(want) {
		t.Fatalf("components = %v, want names %v", refs, want)
	}

	if len(bom.Dependencies) != 1 || bom.Dependencies[0].Ref != bom.Metadata.Component.BomRef {
		t.Fatalf("dependencies = %+v, want one entry for the project", bom.Dependencies)
	}
	depends := map[string]bool{}
	for _, ref := range bom.Dependencies[0].DependsOn {
		depends[ref] = true
	}
	for _, name := range []string{"Go standard library", "golang.org/x/text", "Fortress-XS", "onnxruntime"} {
		if !depends[refs[name]] {
			t.Fatalf("dependsOn = %v, missing %s (%s)", bom.Dependencies[0].DependsOn, name, refs[name])
		}
	}

	second := filepath.Join(t.TempDir(), "mimefence.cdx.json")
	if res, code := runReleaseScript(t, env, "sbom.sh", "v9.9.9", second); code != 0 {
		t.Fatalf("second sbom.sh exit = %d, output = %s", code, res)
	}
	raw2, err := os.ReadFile(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, raw2) {
		t.Fatal("SBOM output is not deterministic")
	}
}
