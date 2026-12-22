package xray

import (
	"testing"

	"xray-checker/models"
)

func trojan(server string, labels map[string]string) *models.ProxyConfig {
	return &models.ProxyConfig{
		Protocol:      "trojan",
		Server:        server,
		Port:          443,
		Name:          "n",
		Password:      "pw",
		MetricsLabels: labels,
	}
}

func TestIsConfigsEqual_DetectsMetricsLabelChange(t *testing.T) {
	old := []*models.ProxyConfig{trojan("1.1.1.1", map[string]string{"location": "NL"})}

	// Same connection, same labels -> equal.
	same := []*models.ProxyConfig{trojan("1.1.1.1", map[string]string{"location": "NL"})}
	if !IsConfigsEqual(old, same) {
		t.Errorf("identical configs should be equal")
	}

	// Same connection, changed label value -> not equal (must trigger refresh).
	changedVal := []*models.ProxyConfig{trojan("1.1.1.1", map[string]string{"location": "DE"})}
	if IsConfigsEqual(old, changedVal) {
		t.Errorf("a changed metrics label value must be detected as a change")
	}

	// Same connection, added label key -> not equal.
	addedKey := []*models.ProxyConfig{trojan("1.1.1.1", map[string]string{"location": "NL", "hoster": "X"})}
	if IsConfigsEqual(old, addedKey) {
		t.Errorf("an added metrics label key must be detected as a change")
	}

	// Removed all labels -> not equal.
	noLabels := []*models.ProxyConfig{trojan("1.1.1.1", nil)}
	if IsConfigsEqual(old, noLabels) {
		t.Errorf("removing metrics labels must be detected as a change")
	}

	// Different connection -> not equal (baseline behavior preserved).
	diffConn := []*models.ProxyConfig{trojan("9.9.9.9", map[string]string{"location": "NL"})}
	if IsConfigsEqual(old, diffConn) {
		t.Errorf("different server must be detected as a change")
	}
}

// Any edit that alters the generated outbound or the exported labels must count as a
// subscription change, including the fields stable_id leaves out on purpose.
func TestIsConfigsEqual_DetectsAnyConfigChange(t *testing.T) {
	hysteria := func() *models.ProxyConfig {
		return &models.ProxyConfig{
			Protocol: "hysteria", Server: "example.com", Port: 443, Name: "A", SubName: "sub", GroupName: "group",
			Security: "tls", SNI: "example.com", HysteriaAuth: "auth",
			HysteriaObfs: "salamander", HysteriaObfsPassword: "obfs", HysteriaPorts: "20000-30000", HysteriaHopInterval: 30,
		}
	}
	password := func(protocol string) func() *models.ProxyConfig {
		return func() *models.ProxyConfig {
			return &models.ProxyConfig{Protocol: protocol, Server: "example.com", Port: 443, Name: "A", Password: "old"}
		}
	}

	cases := map[string]struct {
		base   func() *models.ProxyConfig
		change func(*models.ProxyConfig)
	}{
		"name":                  {hysteria, func(p *models.ProxyConfig) { p.Name = "B" }},
		"sub name":              {hysteria, func(p *models.ProxyConfig) { p.SubName = "other" }},
		"group name":            {hysteria, func(p *models.ProxyConfig) { p.GroupName = "other" }},
		"sni":                   {hysteria, func(p *models.ProxyConfig) { p.SNI = "other.example.com" }},
		"hysteria auth":         {hysteria, func(p *models.ProxyConfig) { p.HysteriaAuth = "new" }},
		"hysteria obfs secret":  {hysteria, func(p *models.ProxyConfig) { p.HysteriaObfsPassword = "new" }},
		"hysteria hop interval": {hysteria, func(p *models.ProxyConfig) { p.HysteriaHopInterval = 60 }},
		"trojan password":       {password("trojan"), func(p *models.ProxyConfig) { p.Password = "new" }},
		"shadowsocks password":  {password("shadowsocks"), func(p *models.ProxyConfig) { p.Password = "new" }},
	}
	for name, tc := range cases {
		changed := tc.base()
		tc.change(changed)
		if IsConfigsEqual([]*models.ProxyConfig{tc.base()}, []*models.ProxyConfig{changed}) {
			t.Errorf("%s: change not detected", name)
		}
	}
}

// Fields the checker assigns itself must not make an unchanged subscription look
// changed, which would restart Xray on every update; neither must reordering.
func TestIsConfigsEqual_IgnoresAssignedFieldsAndOrder(t *testing.T) {
	parsed := func() (*models.ProxyConfig, *models.ProxyConfig) {
		a, b := trojan("1.1.1.1", map[string]string{"k1": "v1", "k2": "v2"}), trojan("2.2.2.2", nil)
		a.Name, b.Name = "A", "B"
		return a, b
	}
	a, b := parsed()
	running := []*models.ProxyConfig{a, b}
	PrepareProxyConfigs(running)

	a, b = parsed()
	if !IsConfigsEqual(running, []*models.ProxyConfig{b, a}) {
		t.Error("unchanged subscription reported as changed")
	}
}

// Two proxies swapping names keep the same set of names and of connections.
func TestIsConfigsEqual_DetectsSwappedNames(t *testing.T) {
	pair := func(first, second string) []*models.ProxyConfig {
		a, b := trojan("1.1.1.1", nil), trojan("2.2.2.2", nil)
		a.Name, b.Name = first, second
		return []*models.ProxyConfig{a, b}
	}
	if IsConfigsEqual(pair("A", "B"), pair("B", "A")) {
		t.Error("swapped names must be detected as a change")
	}
}
