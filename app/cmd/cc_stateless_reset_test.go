package cmd

// FORK (cc): tests of the stable QUIC stateless reset key.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/apernet/hysteria/core/v2/server"
)

// ccObserveLogger replaces the global logger for the test and returns the
// recorded entries.
func ccObserveLogger(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.InfoLevel)
	previous := logger
	logger = zap.New(core)
	t.Cleanup(func() { logger = previous })
	return logs
}

// ccWriteCert writes a self-signed certificate for priv and returns its path.
func ccWriteCert(t *testing.T, dir string, priv crypto.Signer) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "srk.test"},
		DNSNames:     []string{"srk.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	require.NoError(t, err)
	p := filepath.Join(dir, "cert.pem")
	require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return p
}

func ccWriteKey(t *testing.T, dir, name, typ string, der []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600))
	return p
}

func ccWritePKCS8(t *testing.T, dir, name string, priv crypto.Signer) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	return ccWriteKey(t, dir, name, "PRIVATE KEY", der)
}

func ccFillResetKey(t *testing.T, c *serverConfig) *server.Config {
	t.Helper()
	hyConfig := &server.Config{}
	require.NoError(t, c.fillCCStatelessResetKey(hyConfig))
	return hyConfig
}

func TestCCStatelessResetKeyStableAcrossLoads(t *testing.T) {
	ccObserveLogger(t)
	dir := t.TempDir()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tlsConfig := &serverConfigTLS{Cert: ccWriteCert(t, dir, priv), Key: ccWritePKCS8(t, dir, "key.pem", priv)}

	// Two independent config loads, as two process starts would do.
	first := ccFillResetKey(t, &serverConfig{TLS: tlsConfig})
	second := ccFillResetKey(t, &serverConfig{TLS: &serverConfigTLS{Cert: tlsConfig.Cert, Key: tlsConfig.Key}})
	require.NotNil(t, first.StatelessResetKey)
	require.NotNil(t, second.StatelessResetKey)
	assert.Equal(t, *first.StatelessResetKey, *second.StatelessResetKey)
	assert.NotEqual(t, [32]byte{}, [32]byte(*first.StatelessResetKey))
}

// Fixed vector: Ed25519 key with seed 00 01 … 1f, i.e. PKCS #8 DER
// 302e020100300506032b657004220420 || seed; HKDF-SHA256 (empty salt) with
// ccStatelessResetKeyInfo, computed independently of Go. A change here means
// every node gets a new reset key: one slow reconnect across the fleet.
func TestCCStatelessResetKeyVector(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	dir := t.TempDir()
	key, err := ccStatelessResetKeyFromTLS(ccWriteCert(t, dir, priv), ccWritePKCS8(t, dir, "key.pem", priv), nil)
	require.NoError(t, err)
	assert.Equal(t, "395d11e681ebd34fbfc65fa21dce6367302f3349fdf2246ac24f67e73263ef6a", hex.EncodeToString(key[:]))
}

func TestCCStatelessResetKeyFollowsTLSKey(t *testing.T) {
	ccObserveLogger(t)
	dirA, dirB := t.TempDir(), t.TempDir()
	privA, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	a := ccFillResetKey(t, &serverConfig{TLS: &serverConfigTLS{Cert: ccWriteCert(t, dirA, privA), Key: ccWritePKCS8(t, dirA, "key.pem", privA)}})
	b := ccFillResetKey(t, &serverConfig{TLS: &serverConfigTLS{Cert: ccWriteCert(t, dirB, privB), Key: ccWritePKCS8(t, dirB, "key.pem", privB)}})
	require.NotNil(t, a.StatelessResetKey)
	require.NotNil(t, b.StatelessResetKey)
	assert.NotEqual(t, *a.StatelessResetKey, *b.StatelessResetKey)
}

// The same key written in another encoding gives the same reset key: the
// derivation uses the parsed key, not the file bytes.
func TestCCStatelessResetKeyIgnoresKeyEncoding(t *testing.T) {
	ccObserveLogger(t)

	t.Run("ecdsa SEC 1 vs PKCS 8", func(t *testing.T) {
		dir := t.TempDir()
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		cert := ccWriteCert(t, dir, priv)
		sec1, err := x509.MarshalECPrivateKey(priv)
		require.NoError(t, err)
		k8, err := ccStatelessResetKeyFromTLS(cert, ccWritePKCS8(t, dir, "pkcs8.pem", priv), nil)
		require.NoError(t, err)
		k1, err := ccStatelessResetKeyFromTLS(cert, ccWriteKey(t, dir, "sec1.pem", "EC PRIVATE KEY", sec1), nil)
		require.NoError(t, err)
		assert.Equal(t, *k8, *k1)
	})

	t.Run("rsa PKCS 1 vs PKCS 8", func(t *testing.T) {
		dir := t.TempDir()
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		cert := ccWriteCert(t, dir, priv)
		k8, err := ccStatelessResetKeyFromTLS(cert, ccWritePKCS8(t, dir, "pkcs8.pem", priv), nil)
		require.NoError(t, err)
		k1, err := ccStatelessResetKeyFromTLS(cert, ccWriteKey(t, dir, "pkcs1.pem", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(priv)), nil)
		require.NoError(t, err)
		assert.Equal(t, *k8, *k1)
	})

	t.Run("ed25519 with CRLF line endings", func(t *testing.T) {
		dir := t.TempDir()
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		cert := ccWriteCert(t, dir, priv)
		lf := ccWritePKCS8(t, dir, "lf.pem", priv)
		b, err := os.ReadFile(lf)
		require.NoError(t, err)
		var crlf []byte
		for _, c := range b {
			if c == '\n' {
				crlf = append(crlf, '\r')
			}
			crlf = append(crlf, c)
		}
		crlfPath := filepath.Join(dir, "crlf.pem")
		require.NoError(t, os.WriteFile(crlfPath, crlf, 0o600))
		kLF, err := ccStatelessResetKeyFromTLS(cert, lf, nil)
		require.NoError(t, err)
		kCRLF, err := ccStatelessResetKeyFromTLS(cert, crlfPath, nil)
		require.NoError(t, err)
		assert.Equal(t, *kLF, *kCRLF)
	})
}

// ACME has no key file at config time: upstream path (nil key, core draws a
// random one per start), with an info line saying why.
func TestCCStatelessResetKeyACMEIsUpstream(t *testing.T) {
	logs := ccObserveLogger(t)
	hyConfig := ccFillResetKey(t, &serverConfig{ACME: &serverConfigACME{Domains: []string{"srk.test"}}})
	assert.Nil(t, hyConfig.StatelessResetKey)
	require.Equal(t, 1, logs.Len())
	assert.Equal(t, zapcore.InfoLevel, logs.All()[0].Level)
	assert.Contains(t, logs.All()[0].Message, "random per start")
}

// An unreadable key pair is not a config error here (fillTLSConfig already
// reports those): upstream path with an info line.
func TestCCStatelessResetKeyUnreadableKeyIsUpstream(t *testing.T) {
	logs := ccObserveLogger(t)
	dir := t.TempDir()
	hyConfig := ccFillResetKey(t, &serverConfig{TLS: &serverConfigTLS{
		Cert: filepath.Join(dir, "missing.crt"),
		Key:  filepath.Join(dir, "missing.key"),
	}})
	assert.Nil(t, hyConfig.StatelessResetKey)
	require.Equal(t, 1, logs.Len())
	assert.Equal(t, zapcore.InfoLevel, logs.All()[0].Level)
	assert.Contains(t, logs.All()[0].Message, "cannot derive")
}

// quic.disableStatelessReset: true leaves the key nil; core then does not set
// Transport.StatelessResetKey at all (no resets are sent).
func TestCCStatelessResetKeyDisabled(t *testing.T) {
	logs := ccObserveLogger(t)
	dir := t.TempDir()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	c := &serverConfig{
		TLS:  &serverConfigTLS{Cert: ccWriteCert(t, dir, priv), Key: ccWritePKCS8(t, dir, "key.pem", priv)},
		QUIC: serverConfigQUIC{DisableStatelessReset: true},
	}
	hyConfig := ccFillResetKey(t, c)
	assert.Nil(t, hyConfig.StatelessResetKey)
	assert.Equal(t, 0, logs.Len())
	require.NoError(t, c.fillQUICConfig(hyConfig))
	assert.True(t, hyConfig.QUICConfig.DisableStatelessReset)
}

// The filler runs in Config(): a full config load with a local TLS key sets the
// key, and two loads agree.
func TestCCStatelessResetKeyInConfig(t *testing.T) {
	ccObserveLogger(t)
	dir := t.TempDir()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert, key := ccWriteCert(t, dir, priv), ccWritePKCS8(t, dir, "key.pem", priv)
	load := func() *server.Config {
		c := &serverConfig{
			Listen: "127.0.0.1:0",
			TLS:    &serverConfigTLS{Cert: cert, Key: key, SNIGuard: "disable"},
			Auth:   serverConfigAuth{Type: "password", Password: "srk"},
		}
		hyConfig, err := c.Config()
		require.NoError(t, err)
		t.Cleanup(func() { _ = hyConfig.Conn.Close() })
		return hyConfig
	}
	first, second := load(), load()
	require.NotNil(t, first.StatelessResetKey)
	require.NotNil(t, second.StatelessResetKey)
	assert.Equal(t, *first.StatelessResetKey, *second.StatelessResetKey)
}

// FORK (cc): servers sharing a TLS key pair get different reset keys through the
// per-server salt; the same salt gives the same key.
func TestCCStatelessResetKeySalt(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	dir := t.TempDir()
	cert, key := ccWriteCert(t, dir, priv), ccWritePKCS8(t, dir, "key.pem", priv)
	a1, err := ccStatelessResetKeyFromTLS(cert, key, []byte("node-a\nhost-a\n:443"))
	require.NoError(t, err)
	a2, err := ccStatelessResetKeyFromTLS(cert, key, []byte("node-a\nhost-a\n:443"))
	require.NoError(t, err)
	b, err := ccStatelessResetKeyFromTLS(cert, key, []byte("node-b\nhost-b\n:443"))
	require.NoError(t, err)
	c, err := ccStatelessResetKeyFromTLS(cert, key, []byte("node-a\nhost-a\n:8443"))
	require.NoError(t, err)
	assert.Equal(t, *a1, *a2)
	assert.NotEqual(t, *a1, *b)
	assert.NotEqual(t, *a1, *c)
	assert.NotEqual(t, ccNodeSalt(":443"), ccNodeSalt(":8443"))
	assert.Equal(t, ccNodeSalt(":443"), ccNodeSalt(":443"))
}
