// Package mimefence exposes the release metadata written at the repository root.
package mimefence

import _ "embed"

// DeployVersionJSON is the deploy tool's .deploy-version.json. The checked-in
// copy is empty; touchflows-deploy replaces it with the release commit before
// the build hook runs.
//
//go:embed all:.deploy-version.json
var DeployVersionJSON []byte
