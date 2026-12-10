package cmd

// FORK (cc): tests of the cc ACL config: rule webhooks, the auth.tags store
// and the tags API wiring.

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/apernet/hysteria/core/v2/server"
	"github.com/apernet/hysteria/extras/v2/outbounds/acl"
)

const ccTestConfigYAML = `
trafficStats:
  listen: 127.0.0.1:0
  secret: s3cret
acl:
  rules:
    - outbound: reject
      match: '"torrent" in auth.tags && !(dst.port in [53, 80, 443])'
    - outbound: reject
      match: protocol == "bittorrent"
      webhook: { url: "http://127.0.0.1:9000/hy2/acl", deduplication: 1800 }
    - legacy: reject(blocked.example)
    - outbound: default
`

func ccTestConfig(t *testing.T, yaml string) *serverConfig {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(yaml)))
	var c serverConfig
	require.NoError(t, v.Unmarshal(&c))
	return &c
}

func TestCCACLConfigWebhook(t *testing.T) {
	c := ccTestConfig(t, ccTestConfigYAML)
	rules, field, err := c.ACL.aclRules()
	require.NoError(t, err)
	assert.Equal(t, "acl.rules", field)
	assert.Equal(t, []acl.Rule{
		{Outbound: "reject", Match: `"torrent" in auth.tags && !(dst.port in [53, 80, 443])`, Source: "rules[0]"},
		{Outbound: "reject", Match: `protocol == "bittorrent"`, Source: "rules[1]",
			Webhook: &acl.RuleWebhook{URL: "http://127.0.0.1:9000/hy2/acl", Deduplication: 1800 * time.Second}},
		{Outbound: "reject", Match: `legacy("blocked.example")`, Source: "rules[2] line 1"},
		{Outbound: "default", Source: "rules[3]"},
	}, rules)
}

func TestCCACLConfigWebhookErrors(t *testing.T) {
	for name, tt := range map[string]struct {
		entry   serverConfigACLRule
		wantErr string
	}{
		"relative url":  {serverConfigACLRule{Outbound: "reject", Webhook: &serverConfigACLRuleWebhook{URL: "/hy2"}}, "rules[0]: webhook url must be an absolute http(s) URL"},
		"no scheme":     {serverConfigACLRule{Outbound: "reject", Webhook: &serverConfigACLRuleWebhook{URL: "127.0.0.1:9000/x"}}, "rules[0]: "},
		"ftp":           {serverConfigACLRule{Outbound: "reject", Webhook: &serverConfigACLRuleWebhook{URL: "ftp://127.0.0.1/x"}}, "rules[0]: webhook url must be"},
		"empty":         {serverConfigACLRule{Outbound: "reject", Webhook: &serverConfigACLRuleWebhook{}}, "rules[0]: webhook url must be"},
		"on legacy":     {serverConfigACLRule{Legacy: "reject(all)", Webhook: &serverConfigACLRuleWebhook{URL: "http://127.0.0.1/x"}}, "rules[0]: webhook is only allowed on rules with an outbound"},
		"on legacyFile": {serverConfigACLRule{LegacyFile: "x.txt", Webhook: &serverConfigACLRuleWebhook{URL: "http://127.0.0.1/x"}}, "rules[0]: webhook is only allowed"},
		"webhook alone": {serverConfigACLRule{Webhook: &serverConfigACLRuleWebhook{URL: "http://127.0.0.1/x"}}, "rules[0]: exactly one of outbound, legacy and legacyFile must be set"},
	} {
		_, _, err := (&serverConfigACL{Rules: []serverConfigACLRule{tt.entry}}).aclRules()
		if assert.Error(t, err, name) {
			assert.Contains(t, err.Error(), tt.wantErr, name)
		}
	}
}

func TestCCACLRulesFileWebhook(t *testing.T) {
	file := writeTempFile(t, "rules.yaml", `
- outbound: reject
  match: protocol == "bittorrent"
  webhook:
    url: https://hooks.example/acl
- outbound: default
`)
	rules, field, err := (&serverConfigACL{RulesFile: file}).aclRules()
	require.NoError(t, err)
	assert.Equal(t, "acl.rulesFile", field)
	assert.Equal(t, &acl.RuleWebhook{URL: "https://hooks.example/acl"}, rules[0].Webhook)
	assert.Nil(t, rules[1].Webhook)

	bad := writeTempFile(t, "bad.yaml", "- outbound: reject\n  webhook:\n    url: http://x/y\n    dedup: 5\n")
	_, _, err = (&serverConfigACL{RulesFile: bad}).aclRules()
	assert.Error(t, err, "unknown webhook keys are rejected in rulesFile")
}

// acl translate output keeps the upstream shape (no webhook key).
func TestCCACLTranslateUnchanged(t *testing.T) {
	out, err := translateLegacyACL("reject(blocked.example)\n")
	require.NoError(t, err)
	assert.NotContains(t, string(out), "webhook")
}

func TestCCACLEngineWiring(t *testing.T) {
	c := ccTestConfig(t, ccTestConfigYAML)
	hyConfig := &server.Config{}
	require.NoError(t, c.fillOutboundConfig(hyConfig))
	require.NotNil(t, c.ccUserTags, "rules use auth.tags: store kept for the API")

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusTeapot) })
	h := c.ccTrafficStatsHandler(upstream)
	req := httptest.NewRequest(http.MethodPut, "/cc/tags/torrent", bytes.NewBufferString(`{"users":{"alice":4102444800}}`))
	req.Header.Set("Authorization", "s3cret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.Equal(t, []string{"torrent"}, c.ccUserTags.Active("alice"))
	// The engine reads the same store.
	_, err := hyConfig.Outbound.TCP(&server.RequestInfo{AuthID: "alice"}, "203.0.113.5:8080")
	assert.ErrorContains(t, err, "rejected")

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/traffic", nil))
	assert.Equal(t, http.StatusTeapot, rec.Code, "other paths go upstream")
}

func TestCCACLTagsNeedTrafficStats(t *testing.T) {
	c := ccTestConfig(t, `
acl:
  rules:
    - outbound: reject
      match: '"torrent" in auth.tags'
`)
	err := c.fillOutboundConfig(&server.Config{})
	if assert.Error(t, err) {
		assert.Contains(t, err.Error(), "trafficStats.listen is required")
		assert.Contains(t, err.Error(), "acl.rules")
	}
}

// No new keys: upstream engine, no /cc/tags.
func TestCCACLUpstreamWhenUnused(t *testing.T) {
	c := ccTestConfig(t, `
trafficStats:
  listen: 127.0.0.1:0
acl:
  rules:
    - outbound: reject
      match: auth.id == "x"
    - legacy: reject(blocked.example)
`)
	require.NoError(t, c.fillOutboundConfig(&server.Config{}))
	assert.Nil(t, c.ccUserTags)

	// $env / bare auth reach no new field explicitly: upstream engine, and no
	// trafficStats needed.
	c = ccTestConfig(t, `
acl:
  rules:
    - outbound: reject
      match: $env.auth.id == "x"
    - outbound: reject
      match: let a = auth; a.id == "y"
`)
	require.NoError(t, c.fillOutboundConfig(&server.Config{}))
	assert.Nil(t, c.ccUserTags)
	upstream := http.NotFoundHandler()
	h := c.ccTrafficStatsHandler(upstream)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/cc/tags", nil))
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// Protocol only (no tags): engine is cc, but there is no tags API.
	c = ccTestConfig(t, `
acl:
  rules:
    - outbound: reject
      match: protocol == "bittorrent"
`)
	require.NoError(t, c.fillOutboundConfig(&server.Config{}))
	assert.Nil(t, c.ccUserTags)
}

// A resolver config error keeps its upstream field, also with cc rules.
func TestCCACLResolverErrorField(t *testing.T) {
	for _, rules := range []string{"    - outbound: reject\n      match: protocol == \"bittorrent\"\n", "    - outbound: reject\n      match: dst.port == 1\n"} {
		c := ccTestConfig(t, "acl:\n  rules:\n"+rules+"resolver:\n  type: tcp\n")
		err := c.fillOutboundConfig(&server.Config{})
		var ce configError
		if assert.ErrorAs(t, err, &ce) {
			assert.Equal(t, "resolver.tcp.addr", ce.Field)
		}
	}
}
