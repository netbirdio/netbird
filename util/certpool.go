package util

import (
	"crypto/x509"
	"sync"

	"github.com/netbirdio/netbird/util/embeddedroots"
)

var (
	globalCertPool *x509.CertPool
	setPoolOnce    sync.Once
)

func init() {
	systemPool, err := x509.SystemCertPool()
	if err == nil && systemPool != nil {
		globalCertPool = systemPool
	} else {
		globalCertPool = embeddedroots.Get().Clone()
	}
}

// SetGlobalCertPool set the new pool of CA certificates.
func SetGlobalCertPool(newCertPool *x509.CertPool) {
	if newCertPool != nil {
		setPoolOnce.Do(func() {
			globalCertPool = newCertPool.Clone()
		})
	}
}

// GetGlobalCertPool can be used to gather the CA certificates.
func GetGlobalCertPool() *x509.CertPool {
	return globalCertPool.Clone()
}
