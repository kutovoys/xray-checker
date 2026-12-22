package xray

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"xray-checker/models"
)

func PrepareProxyConfigs(proxies []*models.ProxyConfig) {
	for i := range proxies {
		proxies[i].Index = i
	}
	// Assign final StableIDs over the whole set so that identical-connection configs
	// are separated deterministically (see models.AssignStableIDs).
	models.AssignStableIDs(proxies)
}

// configSignature fingerprints a proxy's whole parsed config. The stable_id is not
// enough: it leaves out the name and secrets on purpose, so a rename, a rotated
// password or a changed obfuscation setting would go unnoticed until a restart.
// Index and StableID are assigned by the checker after parsing and are left out.
func configSignature(cfg *models.ProxyConfig) string {
	c := *cfg
	c.Index = 0
	c.StableID = ""
	// Marshalling is deterministic (map keys are sorted) and cannot fail for this
	// struct, which holds only strings, numbers, booleans and collections of strings.
	b, _ := json.Marshal(c)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func IsConfigsEqual(old, new []*models.ProxyConfig) bool {
	if len(old) != len(new) {
		return false
	}

	// Compare on the content signature, not the assigned StableID which may carry a
	// collision suffix, so the comparison is independent of dedup ordering and detects
	// any change to a proxy.
	oldCounts := make(map[string]int, len(old))
	newCounts := make(map[string]int, len(new))

	for _, cfg := range old {
		oldCounts[configSignature(cfg)]++
	}
	for _, cfg := range new {
		newCounts[configSignature(cfg)]++
	}

	if len(oldCounts) != len(newCounts) {
		return false
	}
	for sig, n := range oldCounts {
		if newCounts[sig] != n {
			return false
		}
	}

	return true
}
