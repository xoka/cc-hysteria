package cmd

// FORK (cc): stable QUIC stateless reset key (CC-FORK.md, patch 3).
//
// Upstream (core/server/server.go) turns stateless resets on, but when
// server.Config.StatelessResetKey is nil it draws a random key at every start.
// Reset tokens are HMAC(key, connection ID), so after a restart the server
// answers packets of old connections with resets the clients don't recognise,
// and the clients hang on the dead connection until their idle timeout.
//
// With a local TLS key (tls.key) the key is derived from it: whoever holds the
// TLS key can already impersonate the server, so the derived key adds no
// exposure; it is stable across restarts and changes only when the TLS key
// changes. ACME (no key file at config time) or an unreadable key pair keeps
// the upstream behaviour (random key per start). quic.disableStatelessReset
// still turns resets off completely.

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"github.com/apernet/quic-go"
	"go.uber.org/zap"

	"github.com/apernet/hysteria/core/v2/server"
)

// ccStatelessResetKeyInfo is the HKDF info string. Changing it changes the
// reset key of every server, i.e. one slow reconnect for all clients.
const ccStatelessResetKeyInfo = "cc-hysteria quic stateless reset v1"

func (c *serverConfig) fillCCStatelessResetKey(hyConfig *server.Config) error {
	if c.QUIC.DisableStatelessReset {
		return nil
	}
	if c.TLS == nil {
		logger.Info("QUIC stateless reset key is random per start: no local TLS key file (acme)")
		return nil
	}
	key, err := ccStatelessResetKeyFromTLS(c.TLS.Cert, c.TLS.Key, ccNodeSalt(c.Listen))
	if err != nil {
		logger.Info("QUIC stateless reset key is random per start: cannot derive it from the TLS key", zap.Error(err))
		return nil
	}
	hyConfig.StatelessResetKey = key
	logger.Info("QUIC stateless reset key derived from the TLS key", zap.String("key", c.TLS.Key))
	return nil
}

// ccStatelessResetKeyFromTLS derives the reset key from the parsed TLS private
// key in canonical PKCS #8 DER form, so the same key written as PKCS #1, SEC 1
// or PKCS #8 (or with other line endings) yields the same reset key.
func ccStatelessResetKeyFromTLS(certFile, keyFile string, salt []byte) (*quic.StatelessResetKey, error) {
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("marshal TLS private key: %w", err)
	}
	var key quic.StatelessResetKey
	b, err := hkdf.Key(sha256.New, der, salt, ccStatelessResetKeyInfo, len(key))
	if err != nil {
		return nil, err
	}
	copy(key[:], b)
	return &key, nil
}

// ccNodeSalt is the HKDF salt that keeps the reset key apart between servers that
// share one TLS key pair (an imported certificate on several nodes, or several
// listeners on one node): /etc/machine-id, the host name and the listen address.
// All three are stable across restarts of the same server. Sharing a reset key
// would let a packet with one server's connection ID make another server emit a
// valid reset for it (RFC 9000 §21.11); the salt rules that out. A missing part is
// simply left empty.
func ccNodeSalt(listen string) []byte {
	machineID, _ := os.ReadFile("/etc/machine-id")
	host, _ := os.Hostname()
	return []byte(strings.TrimSpace(string(machineID)) + "\n" + host + "\n" + listen)
}
