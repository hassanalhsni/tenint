package contracts

import "embed"

// Templates are versioned external contracts. Go validation mirrors these contracts.
//
//go:embed templates/*.json
var Templates embed.FS

var Names = []string{"audit-v1.json", "config-v1.json", "policy-v1.json"}
