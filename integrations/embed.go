// Package integrations embeds the built-in source packs (spec section 10.1).
package integrations

import "embed"

// Packs holds one directory per product: mappings, filters, sources and lists as YAML.
//
//go:embed wazuh/mappings wazuh/filters wazuh/sources wazuh/lists
//go:embed content/mappings
//go:embed splunk/mappings splunk/sources
//go:embed microsoft_defender/mappings microsoft_defender/sources
//go:embed microsoft_sentinel/mappings microsoft_sentinel/sources
//go:embed google_secops/mappings google_secops/sources
//go:embed datadog/mappings datadog/sources
//go:embed qradar/mappings qradar/sources
//go:embed fortisiem/mappings fortisiem/sources
//go:embed gurucul/mappings gurucul/sources
//go:embed ocsf/mappings ocsf/sources
//go:embed elastic/mappings elastic/sources
//go:embed outlook/mappings outlook/sources
//go:embed */manifest.yaml
var Packs embed.FS

// AlertPacks are the packs `soar seed` installs after the shared content modules: each
// brings alert sources (disabled until configured) and their mappings.
var AlertPacks = []string{"wazuh", "splunk", "microsoft_defender", "microsoft_sentinel", "google_secops", "datadog", "qradar", "fortisiem", "gurucul", "ocsf", "elastic"}
