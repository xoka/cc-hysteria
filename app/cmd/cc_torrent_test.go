package cmd

// FORK (cc): tests of the ccTorrent config key.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/trafficlogger"
)

func TestCCTorrentAbsentKeyIsUpstream(t *testing.T) {
	c := &serverConfig{TrafficStats: serverConfigTrafficStats{Listen: ":9999"}}
	hyConfig := &server.Config{}
	require.NoError(t, c.fillCCTorrent(hyConfig))
	assert.Nil(t, hyConfig.CC)

	tss := trafficlogger.NewTrafficStatsServer("")
	h := ccTrafficStatsHandler(hyConfig, "", tss)
	assert.Same(t, tss, h, "no restriction API without the key")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, trafficlogger.CCRestrictionsPath, nil))
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestCCTorrentDetectionOnly(t *testing.T) {
	c := &serverConfig{CCTorrent: &serverConfigCCTorrent{}}
	hyConfig := &server.Config{}
	require.NoError(t, c.fillCCTorrent(hyConfig))
	require.NotNil(t, hyConfig.CC)
	assert.True(t, hyConfig.CC.TorrentDetection)
	assert.Nil(t, hyConfig.CC.TorrentReporter)
	assert.Nil(t, hyConfig.CC.PortRestrictions, "restrictions need the Traffic Stats API")
}

func TestCCTorrentWithWebhookAndTrafficStats(t *testing.T) {
	c := &serverConfig{
		CCTorrent:    &serverConfigCCTorrent{Webhook: "http://127.0.0.1:9000/hy2/torrent", Deduplication: 60},
		TrafficStats: serverConfigTrafficStats{Listen: ":9999", Secret: "s"},
	}
	hyConfig := &server.Config{}
	require.NoError(t, c.fillCCTorrent(hyConfig))
	require.NotNil(t, hyConfig.CC)
	require.IsType(t, &server.CCTorrentWebhook{}, hyConfig.CC.TorrentReporter)
	defer hyConfig.CC.TorrentReporter.(*server.CCTorrentWebhook).Close()
	require.NotNil(t, hyConfig.CC.PortRestrictions)

	h := ccTrafficStatsHandler(hyConfig, "s", trafficlogger.NewTrafficStatsServer("s"))
	req := httptest.NewRequest(http.MethodGet, trafficlogger.CCRestrictionsPath, nil)
	req.Header.Set("Authorization", "s")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestCCTorrentBadWebhook(t *testing.T) {
	c := &serverConfig{CCTorrent: &serverConfigCCTorrent{Webhook: "127.0.0.1:9000"}}
	err := c.fillCCTorrent(&server.Config{})
	var ce configError
	require.ErrorAs(t, err, &ce)
	assert.Equal(t, "ccTorrent.webhook", ce.Field)
}

// viper drops empty maps: "ccTorrent: {}" and a bare "ccTorrent:" are the same
// as no key. At least one subkey turns the feature on.
func TestCCTorrentYAMLForms(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		present bool
	}{
		{"absent", "listen: :443\n", false},
		{"empty map", "ccTorrent: {}\n", false},
		{"null", "ccTorrent:\n", false},
		{"deduplication only", "ccTorrent:\n  deduplication: 0\n", true},
		{"webhook", "ccTorrent:\n  webhook: http://127.0.0.1:9000/x\n", true},
	}
	for _, c := range cases {
		path := filepath.Join(t.TempDir(), "server.yaml")
		require.NoError(t, os.WriteFile(path, []byte(c.yaml), 0o600))
		v := viper.New()
		v.SetConfigFile(path)
		require.NoError(t, v.ReadInConfig(), c.name)
		var config serverConfig
		require.NoError(t, v.Unmarshal(&config), c.name)
		assert.Equal(t, c.present, config.CCTorrent != nil, c.name)
	}
}
