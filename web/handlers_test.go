package web

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xray-checker/checker"
	"xray-checker/config"
	"xray-checker/models"
	"xray-checker/xray"
)

func TestConfigByStableID(t *testing.T) {
	previous := config.CLIConfig
	t.Cleanup(func() { config.CLIConfig = previous })
	config.CLIConfig = config.CLI{}
	config.CLIConfig.Web.ShowServerDetails = true
	config.CLIConfig.Xray.StartPort = 12000
	config.CLIConfig.Xray.LogLevel = "warning"
	proxy := &models.ProxyConfig{StableID: "ac9a91a2d3eb090b", Index: 7, Name: "test", Protocol: "vless", Server: "node.example", Port: 443,
		UUID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Type: "xhttp", Security: "tls",
		RawXhttpSettings: `{"path":"/stream","mode":"auto","extra":{"headers":{"Authorization":"private-token"}}}`}
	other := &models.ProxyConfig{StableID: "other", Server: "other.example", Protocol: "socks", Port: 1080}
	pc := checker.NewProxyChecker([]*models.ProxyConfig{other, proxy}, 12000, "", 1, "", "", 1, 1, "ip", 1)
	handler := ConfigStatusHandler(pc)
	get := func(id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/config/"+id, nil))
		return w
	}
	w := get(proxy.StableID)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected response %d %v", w.Code, w.Header())
	}
	want, err := xray.NewConfigGenerator().GenerateConfig([]*models.ProxyConfig{proxy}, 12000, "warning")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.Body.Bytes(), want) {
		t.Fatal("response differs from the generated single-server Xray configuration")
	}
	for _, value := range []string{proxy.UUID, "private-token", proxy.Server} {
		if !strings.Contains(w.Body.String(), value) {
			t.Fatal("configuration is incomplete or masked")
		}
	}
	if get("").Code != 400 || get("unknown").Code != 404 {
		t.Fatal("bad ID handling")
	}
	// No check results yet. Status requests must not return configuration.
	for _, tc := range []struct {
		show, public bool
		query        string
	}{{true, false, "?status=1"}, {false, false, ""}, {true, true, ""}} {
		config.CLIConfig.Web.ShowServerDetails = tc.show
		config.CLIConfig.Web.Public = tc.public
		if got := get(proxy.StableID + tc.query); got.Code != 404 || !strings.Contains(got.Body.String(), "Status not available") {
			t.Errorf("status mode %+v: %d", tc, got.Code)
		}
	}
}
