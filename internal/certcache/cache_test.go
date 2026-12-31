package certcache

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func generateTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	return generateTestCAOnCurve(t, elliptic.P256())
}

func generateTestCAOnCurve(t *testing.T, curve elliptic.Curve) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()

	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert, key
}

func newTestCache(t *testing.T, caCert *x509.Certificate, caKey crypto.Signer, maxSize int) *Cache {
	t.Helper()
	return newTestCacheWithKeyAlgorithm(t, caCert, caKey, maxSize, KeyAlgorithmECDSAP256)
}

func newTestCacheWithKeyAlgorithm(t *testing.T, caCert *x509.Certificate, caKey crypto.Signer, maxSize int, keyAlgorithm KeyAlgorithm) *Cache {
	t.Helper()
	c, err := NewFromCA(caCert, caKey, maxSize, 72*time.Hour, keyAlgorithm)
	require.NoError(t, err)
	return c
}

func TestNewFromCA_RejectsNonCA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// Leaf cert — not a CA
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Not A CA"},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         false,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	_, err = NewFromCA(cert, key, 10, 72*time.Hour, KeyAlgorithmECDSAP256)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not a CA")
}

func TestNewFromCA_RejectsMissingCertSign(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Bad CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature, // missing CertSign
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	_, err = NewFromCA(cert, key, 10, 72*time.Hour, KeyAlgorithmECDSAP256)
	require.Error(t, err)
	require.Contains(t, err.Error(), "KeyUsageCertSign")
}

func TestNewFromCA_RejectsUnknownKeyAlgorithm(t *testing.T) {
	caCert, caKey := generateTestCA(t)

	_, err := NewFromCA(caCert, caKey, 10, 72*time.Hour, KeyAlgorithm("ecdsa-p521"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported leaf key algorithm")
	require.Contains(t, err.Error(), "ecdsa-p521")
}

func TestParseKeyAlgorithm(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    KeyAlgorithm
		wantErr string
	}{
		{name: "empty selects default", input: "", want: KeyAlgorithmECDSAP256},
		{name: "p256", input: "ecdsa-p256", want: KeyAlgorithmECDSAP256},
		{name: "p384", input: "ecdsa-p384", want: KeyAlgorithmECDSAP384},
		{name: "unknown name", input: "ecdsa-p521", wantErr: "unsupported leaf key algorithm"},
		{name: "unknown format", input: "P-384", wantErr: "unsupported leaf key algorithm"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseKeyAlgorithm(tc.input)
			if tc.wantErr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestGetOrCreate_LeafKeyAlgorithm(t *testing.T) {
	tests := []struct {
		name          string
		keyAlgorithm  KeyAlgorithm
		wantCurveName string
		wantBitSize   int
	}{
		{name: "default (empty)", keyAlgorithm: "", wantCurveName: "P-256", wantBitSize: 256},
		{name: "ecdsa-p256", keyAlgorithm: KeyAlgorithmECDSAP256, wantCurveName: "P-256", wantBitSize: 256},
		{name: "ecdsa-p384", keyAlgorithm: KeyAlgorithmECDSAP384, wantCurveName: "P-384", wantBitSize: 384},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			caCert, caKey := generateTestCA(t)
			c := newTestCacheWithKeyAlgorithm(t, caCert, caKey, 10, tc.keyAlgorithm)

			cert, err := c.GetOrCreate("example.com")
			require.NoError(t, err)
			require.NotNil(t, cert.Leaf)

			pub, ok := cert.Leaf.PublicKey.(*ecdsa.PublicKey)
			require.True(t, ok, "leaf public key is not ECDSA")
			require.Equal(t, tc.wantCurveName, pub.Curve.Params().Name)
			require.Equal(t, tc.wantBitSize, pub.Curve.Params().BitSize)

			priv, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
			require.True(t, ok, "leaf private key is not ECDSA")
			require.Equal(t, tc.wantCurveName, priv.Curve.Params().Name)

			// The leaf must still verify against the CA regardless of key curve.
			pool := x509.NewCertPool()
			pool.AddCert(caCert)
			_, err = cert.Leaf.Verify(x509.VerifyOptions{
				DNSName: "example.com",
				Roots:   pool,
			})
			require.NoError(t, err)
		})
	}
}

// TestGetOrCreate_P384LeafWithP384CA covers the P-384 CA setup from the
// feature request: the leaf is signed with ecdsa-with-SHA384 and its own key
// must be P-384 rather than prime256v1.
func TestGetOrCreate_P384LeafWithP384CA(t *testing.T) {
	caCert, caKey := generateTestCAOnCurve(t, elliptic.P384())
	c := newTestCacheWithKeyAlgorithm(t, caCert, caKey, 10, KeyAlgorithmECDSAP384)

	cert, err := c.GetOrCreate("example.com")
	require.NoError(t, err)
	require.Equal(t, x509.ECDSAWithSHA384, cert.Leaf.SignatureAlgorithm)

	pub, ok := cert.Leaf.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok, "leaf public key is not ECDSA")
	require.Equal(t, "P-384", pub.Curve.Params().Name)

	// The generated certificate must be usable for a real TLS handshake.
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		_ = clientConn.Close()
		_ = serverConn.Close()
	})
	require.NoError(t, clientConn.SetDeadline(time.Now().Add(5*time.Second)))
	require.NoError(t, serverConn.SetDeadline(time.Now().Add(5*time.Second)))

	serverErr := make(chan error, 1)
	go func() {
		srv := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{*cert}})
		serverErr <- srv.Handshake()
	}()
	client := tls.Client(clientConn, &tls.Config{RootCAs: pool, ServerName: "example.com"})
	require.NoError(t, client.Handshake())
	require.NoError(t, <-serverErr)
}

func writeTestCA(t *testing.T, dir string, cert *x509.Certificate, certDER []byte, keyPEM []byte) (string, string) {
	t.Helper()

	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	certPEMBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	require.NoError(t, os.WriteFile(certPath, certPEMBytes, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))

	return certPath, keyPath
}

func TestLoadCA_PKCS8ECKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	certPath, keyPath := writeTestCA(t, t.TempDir(), cert, certDER, keyPEM)

	caCert, signer, err := loadCA(certPath, keyPath)
	require.NoError(t, err)
	require.Equal(t, "Test CA", caCert.Subject.CommonName)
	require.NotNil(t, signer)
}

func TestLoadCA_PKCS8RSAKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test RSA CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	certPath, keyPath := writeTestCA(t, t.TempDir(), cert, certDER, keyPEM)

	caCert, signer, err := loadCA(certPath, keyPath)
	require.NoError(t, err)
	require.Equal(t, "Test RSA CA", caCert.Subject.CommonName)
	require.NotNil(t, signer)
}

func TestLoadCA_PKCS1RSAKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test PKCS1 CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	certPath, keyPath := writeTestCA(t, t.TempDir(), cert, certDER, keyPEM)

	caCert, signer, err := loadCA(certPath, keyPath)
	require.NoError(t, err)
	require.Equal(t, "Test PKCS1 CA", caCert.Subject.CommonName)
	require.NotNil(t, signer)
}

func TestLoadCA_ECKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test EC CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	certPath, keyPath := writeTestCA(t, t.TempDir(), cert, certDER, keyPEM)

	caCert, signer, err := loadCA(certPath, keyPath)
	require.NoError(t, err)
	require.Equal(t, "Test EC CA", caCert.Subject.CommonName)
	require.NotNil(t, signer)
}

func TestLoadCA_KeyFileWithOtherBlocks(t *testing.T) {
	cert, key := generateTestCA(t)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	// DER for the prime256v1 OID, as `openssl ecparam -name prime256v1 -genkey`
	// writes it before the key.
	params, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7})
	require.NoError(t, err)

	paramsPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: params})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	cases := []struct {
		name    string
		keyFile []byte
		wantErr string
	}{
		{name: "EC parameters before the key", keyFile: slices.Concat(paramsPEM, keyPEM)},
		{name: "EC parameters only", keyFile: paramsPEM, wantErr: "no private key PEM block found in CA key"},
		{name: "no PEM block", keyFile: []byte("not a key"), wantErr: "no private key PEM block found in CA key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			certPath, keyPath := writeTestCA(t, t.TempDir(), cert, cert.Raw, tc.keyFile)
			_, signer, err := loadCA(certPath, keyPath)
			if tc.wantErr != "" {
				require.EqualError(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.True(t, key.Equal(signer))
		})
	}
}

func TestGetOrCreate_GeneratesCert(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	c := newTestCache(t, caCert, caKey, 10)

	cert, err := c.GetOrCreate("example.com")
	require.NoError(t, err)
	require.NotNil(t, cert)
	require.NotNil(t, cert.Leaf)
	require.Equal(t, "example.com", cert.Leaf.Subject.CommonName)
	require.Contains(t, cert.Leaf.DNSNames, "example.com")
}

func TestGetOrCreate_VerifiesAgainstCA(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	c := newTestCache(t, caCert, caKey, 10)

	cert, err := c.GetOrCreate("example.com")
	require.NoError(t, err)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	_, err = cert.Leaf.Verify(x509.VerifyOptions{
		DNSName: "example.com",
		Roots:   pool,
	})
	require.NoError(t, err)
}

func TestGetOrCreate_ServesSigningCAForIntermediateChain(t *testing.T) {
	rootCert, rootKey := generateTestCA(t)

	intermediateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	intermediateTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	intermediateDER, err := x509.CreateCertificate(
		rand.Reader,
		intermediateTemplate,
		rootCert,
		&intermediateKey.PublicKey,
		rootKey,
	)
	require.NoError(t, err)
	intermediateCert, err := x509.ParseCertificate(intermediateDER)
	require.NoError(t, err)

	c := newTestCache(t, intermediateCert, intermediateKey, 10)
	cert, err := c.GetOrCreate("example.com")
	require.NoError(t, err)
	require.Len(t, cert.Certificate, 2)

	servedIntermediate, err := x509.ParseCertificate(cert.Certificate[1])
	require.NoError(t, err)
	require.Equal(t, intermediateCert.Raw, servedIntermediate.Raw)

	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(servedIntermediate)

	_, err = cert.Leaf.Verify(x509.VerifyOptions{
		DNSName:       "example.com",
		Roots:         roots,
		Intermediates: intermediates,
	})
	require.NoError(t, err)
}

func TestGetOrCreate_CacheHit(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	c := newTestCache(t, caCert, caKey, 10)

	cert1, err := c.GetOrCreate("example.com")
	require.NoError(t, err)

	cert2, err := c.GetOrCreate("example.com")
	require.NoError(t, err)

	// Same pointer — served from cache
	require.Same(t, cert1, cert2)
	require.Equal(t, 1, c.Len())
}

func TestGetOrCreate_ExpiredLeaf(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	c := newTestCache(t, caCert, caKey, 10)

	cert1, err := c.GetOrCreate("example.com")
	require.NoError(t, err)
	cert1.Leaf.NotAfter = time.Now().Add(-time.Minute)

	cert2, err := c.GetOrCreate("example.com")
	require.NoError(t, err)

	require.NotSame(t, cert1, cert2)
	require.True(t, cert2.Leaf.NotAfter.After(time.Now()))
	require.Equal(t, 1, c.Len())
}

func TestGetOrCreate_DifferentDomains(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	c := newTestCache(t, caCert, caKey, 10)

	cert1, err := c.GetOrCreate("a.example.com")
	require.NoError(t, err)

	cert2, err := c.GetOrCreate("b.example.com")
	require.NoError(t, err)

	require.NotSame(t, cert1, cert2)
	require.Equal(t, 2, c.Len())
}

func TestGetOrCreate_Eviction(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	c := newTestCache(t, caCert, caKey, 3)

	// Fill the cache
	for _, domain := range []string{"a.com", "b.com", "c.com"} {
		_, err := c.GetOrCreate(domain)
		require.NoError(t, err)
	}
	require.Equal(t, 3, c.Len())

	// Adding a 4th evicts the oldest (a.com)
	_, err := c.GetOrCreate("d.com")
	require.NoError(t, err)
	require.Equal(t, 3, c.Len())

	// a.com should be evicted — next call generates a new cert
	certA, err := c.GetOrCreate("a.com")
	require.NoError(t, err)
	require.NotNil(t, certA)
	require.Equal(t, "a.com", certA.Leaf.Subject.CommonName)
}

func TestGetOrCreate_LRUTouchPreventsEviction(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	c := newTestCache(t, caCert, caKey, 3)

	// Fill: a, b, c
	_, err := c.GetOrCreate("a.com")
	require.NoError(t, err)
	_, err = c.GetOrCreate("b.com")
	require.NoError(t, err)
	_, err = c.GetOrCreate("c.com")
	require.NoError(t, err)

	// Touch a.com — now b.com is the oldest
	certA1, err := c.GetOrCreate("a.com")
	require.NoError(t, err)

	// Add d.com — should evict b.com (oldest), not a.com
	_, err = c.GetOrCreate("d.com")
	require.NoError(t, err)

	// a.com should still be cached (same pointer)
	certA2, err := c.GetOrCreate("a.com")
	require.NoError(t, err)
	require.Same(t, certA1, certA2)
}

func TestGetOrCreate_Concurrent(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	c := newTestCache(t, caCert, caKey, 100)

	var wg sync.WaitGroup
	domains := []string{"a.com", "b.com", "c.com", "d.com", "e.com"}

	for i := range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			domain := domains[i%len(domains)]
			cert, err := c.GetOrCreate(domain)
			require.NoError(t, err)
			require.NotNil(t, cert)
		}()
	}

	wg.Wait()
	require.Equal(t, 5, c.Len())
}

type blockingSigner struct {
	inner   crypto.Signer
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
	blockN  int32 // block only when calls == blockN
}

func (s *blockingSigner) Public() crypto.PublicKey { return s.inner.Public() }

func (s *blockingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if s.calls.Add(1) == s.blockN {
		close(s.started)
		<-s.release
	}
	return s.inner.Sign(r, digest, opts)
}

func TestGetOrCreate_DoesNotBlockOtherDomainsOrCacheHitsDuringSigning(t *testing.T) {
	caCert, caKey := generateTestCA(t)
	signer := &blockingSigner{
		inner:   caKey,
		started: make(chan struct{}),
		release: make(chan struct{}),
		blockN:  2, // 1st sign is warm-up for cached.example.com; 2nd sign blocks slow.example.com
	}
	c := newTestCache(t, caCert, signer, 10)

	// Warm the cache with one domain.
	cachedCert, err := c.GetOrCreate("cached.example.com")
	require.NoError(t, err)

	// Start two concurrent callers for slow.example.com; signing will block on the 2nd Sign call.
	type res struct {
		cert *tls.Certificate
		err  error
	}
	slowCh1 := make(chan res, 1)
	slowCh2 := make(chan res, 1)
	go func() {
		cert, err := c.GetOrCreate("slow.example.com")
		slowCh1 <- res{cert: cert, err: err}
	}()

	// Wait until slow.example.com is actively inside CA signing.
	<-signer.started

	// Second caller for the same domain joins the in-flight generation.
	go func() {
		cert, err := c.GetOrCreate("slow.example.com")
		slowCh2 <- res{cert: cert, err: err}
	}()

	// While slow.example.com is blocked in signing, a cache hit must succeed immediately.
	hit, err := c.GetOrCreate("cached.example.com")
	require.NoError(t, err)
	require.Same(t, cachedCert, hit)

	// And minting a different domain must also succeed concurrently without blocking on slow.example.com.
	fast, err := c.GetOrCreate("fast.example.com")
	require.NoError(t, err)
	require.Equal(t, "fast.example.com", fast.Leaf.Subject.CommonName)

	// Unblock slow.example.com and verify both callers received the same cert with a single Sign call.
	close(signer.release)
	r1 := <-slowCh1
	r2 := <-slowCh2
	require.NoError(t, r1.err)
	require.NoError(t, r2.err)
	require.Same(t, r1.cert, r2.cert)
	// Total Sign calls: 1 (cached) + 1 (slow) + 1 (fast) = 3.
	require.Equal(t, int32(3), signer.calls.Load())
}

func TestGetOrCreate_BoundsConcurrentGeneration(t *testing.T) {
	caCert, caKey := generateTestCA(t)

	var active, maxActive atomic.Int32
	countingSigner := &concurrentTrackingSigner{
		inner:     caKey,
		active:    &active,
		maxActive: &maxActive,
		delay:     15 * time.Millisecond,
	}

	c, err := NewFromCA(caCert, countingSigner, 100, 24*time.Hour, KeyAlgorithmECDSAP256)
	require.NoError(t, err)
	c.mintSem = make(chan struct{}, 2)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cert, genErr := c.GetOrCreate(fmt.Sprintf("sub-%d.example.com", idx))
			require.NoError(t, genErr)
			require.NotNil(t, cert)
		}(i)
	}
	wg.Wait()

	require.LessOrEqual(t, maxActive.Load(), int32(2))
	require.Equal(t, int32(0), active.Load())
}

type concurrentTrackingSigner struct {
	inner     crypto.Signer
	active    *atomic.Int32
	maxActive *atomic.Int32
	delay     time.Duration
}

func (s *concurrentTrackingSigner) Public() crypto.PublicKey { return s.inner.Public() }

func (s *concurrentTrackingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	cur := s.active.Add(1)
	for {
		prev := s.maxActive.Load()
		if cur <= prev || s.maxActive.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer s.active.Add(-1)
	time.Sleep(s.delay)
	return s.inner.Sign(r, digest, opts)
}
