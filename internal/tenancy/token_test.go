package tenancy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const (
	testIssuer   = "iron-control-plane"
	testAudience = "iron-proxy"
)

var testEpoch = time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)

func newTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return pub, priv
}

func pemPublicKey(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func signECDSAJWT(t *testing.T, priv *ecdsa.PrivateKey, alg string, claims map[string]any) string {
	t.Helper()
	headerJSON, err := json.Marshal(map[string]string{"alg": alg, "typ": "JWT"})
	require.NoError(t, err)
	claimsJSON, err := json.Marshal(claims)
	require.NoError(t, err)
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	var digest []byte
	var coordSize int
	switch priv.Curve {
	case elliptic.P384():
		sum := sha512.Sum384([]byte(signingInput))
		digest = sum[:]
		coordSize = 48
	case elliptic.P521():
		sum := sha512.Sum512([]byte(signingInput))
		digest = sum[:]
		coordSize = 66
	default:
		t.Fatalf("unsupported curve %v", priv.Curve)
	}
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
	require.NoError(t, err)
	sig := make([]byte, 2*coordSize)
	r.FillBytes(sig[:coordSize])
	s.FillBytes(sig[coordSize:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signMLDSAJWT(t *testing.T, priv *mldsa.PrivateKey, alg string, claims map[string]any) string {
	t.Helper()
	headerJSON, err := json.Marshal(map[string]string{"alg": alg, "typ": "JWT"})
	require.NoError(t, err)
	claimsJSON, err := json.Marshal(claims)
	require.NoError(t, err)
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	sig, err := priv.Sign(rand.Reader, []byte(signingInput), nil)
	require.NoError(t, err)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signJWTWithAlg(t *testing.T, priv ed25519.PrivateKey, alg string, claims map[string]any) string {
	t.Helper()
	headerJSON, err := json.Marshal(map[string]string{"alg": alg, "typ": "JWT"})
	require.NoError(t, err)
	claimsJSON, err := json.Marshal(claims)
	require.NoError(t, err)
	header := base64.RawURLEncoding.EncodeToString(headerJSON)
	payload := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := header + "." + payload
	signature := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func signJWT(t *testing.T, priv ed25519.PrivateKey, claims map[string]any) string {
	t.Helper()
	return signJWTWithAlg(t, priv, "EdDSA", claims)
}

func tamperClaims(t *testing.T, raw string, mutate func(map[string]any)) string {
	t.Helper()
	parts := strings.Split(raw, ".")
	require.Len(t, parts, 3)
	data, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var c map[string]any
	require.NoError(t, json.Unmarshal(data, &c))
	mutate(c)
	payload, err := json.Marshal(c)
	require.NoError(t, err)
	parts[1] = base64.RawURLEncoding.EncodeToString(payload)
	return strings.Join(parts, ".")
}

func withSignature(t *testing.T, raw, signature string) string {
	t.Helper()
	parts := strings.Split(raw, ".")
	require.Len(t, parts, 3)
	parts[2] = signature
	return strings.Join(parts, ".")
}

func TestParsePublicKeys(t *testing.T) {
	t.Parallel()
	pub1, _ := newTestKey(t)
	pub2, _ := newTestKey(t)
	pem1 := pemPublicKey(t, pub1)
	pem2 := pemPublicKey(t, pub2)

	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p384PEM := pemPublicKey(t, &p384Key.PublicKey)

	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	p521PEM := pemPublicKey(t, &p521Key.PublicKey)

	mldsa44Key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	mldsa44PEM := pemPublicKey(t, mldsa44Key.Public())

	mldsa65Key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsa65PEM := pemPublicKey(t, mldsa65Key.Public())

	mldsa87Key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	mldsa87PEM := pemPublicKey(t, mldsa87Key.Public())

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	require.NoError(t, err)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER}))

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaPEM := pemPublicKey(t, &rsaKey.PublicKey)

	wrongTypePEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ecDER}))
	badPKIXPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not a key")}))

	tests := []struct {
		name    string
		data    string
		want    []crypto.PublicKey
		wantErr string
	}{
		{name: "one ed25519 key", data: pem1, want: []crypto.PublicKey{pub1}},
		{name: "two ed25519 keys", data: pem1 + pem2, want: []crypto.PublicKey{pub1, pub2}},
		{name: "p384 key", data: p384PEM, want: []crypto.PublicKey{&p384Key.PublicKey}},
		{name: "p521 key", data: p521PEM, want: []crypto.PublicKey{&p521Key.PublicKey}},
		{name: "mldsa44 key", data: mldsa44PEM, want: []crypto.PublicKey{mldsa44Key.Public()}},
		{name: "mldsa65 key", data: mldsa65PEM, want: []crypto.PublicKey{mldsa65Key.Public()}},
		{name: "mldsa87 key", data: mldsa87PEM, want: []crypto.PublicKey{mldsa87Key.Public()}},
		{name: "mixed rotation bundle", data: pem1 + p384PEM + mldsa65PEM, want: []crypto.PublicKey{pub1, &p384Key.PublicKey, mldsa65Key.Public()}},
		{name: "valid plus corrupt block rejected", data: pem1 + "-----BEGIN PUBLIC KEY-----\nnot-valid-base64!!!\n-----END PUBLIC KEY-----\n", wantErr: "malformed or trailing data"},
		{name: "valid plus trailing garbage rejected", data: pem1 + "trailing garbage", wantErr: "malformed or trailing data"},
		{name: "missing newline between blocks rejected", data: strings.TrimRight(pem1, "\n") + p384PEM + mldsa65PEM, wantErr: "malformed or trailing data"},
		{name: "p256 key rejected", data: ecPEM, wantErr: "unsupported ECDSA curve P-256"},
		{name: "rsa key rejected", data: rsaPEM, wantErr: "unsupported public key type"},
		{name: "wrong pem type", data: wrongTypePEM, wantErr: "unexpected PEM block"},
		{name: "invalid pkix", data: badPKIXPEM, wantErr: "parsing public key"},
		{name: "empty", data: "", wantErr: "no PEM public keys found"},
		{name: "not pem", data: "hello", wantErr: "no PEM public keys found"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParsePublicKeys(tc.data)
			if tc.wantErr != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tc.wantErr)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestVerifierVerify(t *testing.T) {
	t.Parallel()
	pub1, priv1 := newTestKey(t)
	pub2, priv2 := newTestKey(t)
	_, unlisted := newTestKey(t)
	now := testEpoch

	base := func() map[string]any {
		return map[string]any{
			"iss": testIssuer,
			"sub": "tenant-a",
			"aud": testAudience,
			"exp": float64(now.Add(time.Hour).Unix()),
			"jti": "jti-1",
		}
	}

	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p521Priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	mldsa44Priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	mldsa65Priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsa87Priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	tests := []struct {
		name        string
		keys        []crypto.PublicKey
		raw         func(*testing.T) string
		wantSubject string
		wantErr     bool
	}{
		{
			name: "valid es384",
			keys: []crypto.PublicKey{&p384Priv.PublicKey},
			raw: func(t *testing.T) string {
				return signECDSAJWT(t, p384Priv, "ES384", base())
			},
			wantSubject: "tenant-a",
		},
		{
			name: "valid es512",
			keys: []crypto.PublicKey{&p521Priv.PublicKey},
			raw: func(t *testing.T) string {
				return signECDSAJWT(t, p521Priv, "ES512", base())
			},
			wantSubject: "tenant-a",
		},
		{
			name: "valid ml-dsa-44",
			keys: []crypto.PublicKey{mldsa44Priv.Public()},
			raw: func(t *testing.T) string {
				return signMLDSAJWT(t, mldsa44Priv, "ML-DSA-44", base())
			},
			wantSubject: "tenant-a",
		},
		{
			name: "valid ml-dsa-65",
			keys: []crypto.PublicKey{mldsa65Priv.Public()},
			raw: func(t *testing.T) string {
				return signMLDSAJWT(t, mldsa65Priv, "ML-DSA-65", base())
			},
			wantSubject: "tenant-a",
		},
		{
			name: "valid ml-dsa-87",
			keys: []crypto.PublicKey{mldsa87Priv.Public()},
			raw: func(t *testing.T) string {
				return signMLDSAJWT(t, mldsa87Priv, "ML-DSA-87", base())
			},
			wantSubject: "tenant-a",
		},
		{
			name: "mixed bundle accepts es384 alongside ed25519 and ml-dsa-65",
			keys: []crypto.PublicKey{pub1, &p384Priv.PublicKey, mldsa65Priv.Public()},
			raw: func(t *testing.T) string {
				return signECDSAJWT(t, p384Priv, "ES384", base())
			},
			wantSubject: "tenant-a",
		},
		{
			name: "es384 token rejected by ed25519-only verifier",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				return signECDSAJWT(t, p384Priv, "ES384", base())
			},
			wantErr: true,
		},
		{
			name: "ml-dsa-65 signature rejected when header claims ml-dsa-87",
			keys: []crypto.PublicKey{mldsa65Priv.Public(), mldsa87Priv.Public()},
			raw: func(t *testing.T) string {
				return signMLDSAJWT(t, mldsa65Priv, "ML-DSA-87", base())
			},
			wantErr: true,
		},
		{
			name: "es384 wrong signature length rejected",
			keys: []crypto.PublicKey{&p384Priv.PublicKey},
			raw: func(t *testing.T) string {
				return withSignature(t, signECDSAJWT(t, p384Priv, "ES384", base()), base64.RawURLEncoding.EncodeToString(make([]byte, 64)))
			},
			wantErr: true,
		},
		{
			name: "es512 wrong signature length rejected",
			keys: []crypto.PublicKey{&p521Priv.PublicKey},
			raw: func(t *testing.T) string {
				return withSignature(t, signECDSAJWT(t, p521Priv, "ES512", base()), base64.RawURLEncoding.EncodeToString(make([]byte, 96)))
			},
			wantErr: true,
		},
		{
			name: "es384 der-encoded signature rejected",
			keys: []crypto.PublicKey{&p384Priv.PublicKey},
			raw: func(t *testing.T) string {
				tok := signECDSAJWT(t, p384Priv, "ES384", base())
				parts := strings.Split(tok, ".")
				sum := sha512.Sum384([]byte(parts[0] + "." + parts[1]))
				derSig, err := ecdsa.SignASN1(rand.Reader, p384Priv, sum[:])
				require.NoError(t, err)
				return withSignature(t, tok, base64.RawURLEncoding.EncodeToString(derSig))
			},
			wantErr: true,
		},
		{
			name: "es384 zero r and s rejected",
			keys: []crypto.PublicKey{&p384Priv.PublicKey},
			raw: func(t *testing.T) string {
				return withSignature(t, signECDSAJWT(t, p384Priv, "ES384", base()), base64.RawURLEncoding.EncodeToString(make([]byte, 96)))
			},
			wantErr: true,
		},
		{
			name: "es512 r+n out of range rejected",
			keys: []crypto.PublicKey{&p521Priv.PublicKey},
			raw: func(t *testing.T) string {
				tok := signECDSAJWT(t, p521Priv, "ES512", base())
				parts := strings.Split(tok, ".")
				sig, err := base64.RawURLEncoding.DecodeString(parts[2])
				require.NoError(t, err)
				r := new(big.Int).SetBytes(sig[:66])
				r.Add(r, elliptic.P521().Params().N)
				// Only test when r+n still fits in 66 bytes (528 bits > 521 bits).
				if len(r.Bytes()) <= 66 {
					r.FillBytes(sig[:66])
				} else {
					elliptic.P521().Params().N.FillBytes(sig[:66])
				}
				return withSignature(t, tok, base64.RawURLEncoding.EncodeToString(sig))
			},
			wantErr: true,
		},
		{
			name: "es384 header rejected by p521 key",
			keys: []crypto.PublicKey{&p521Priv.PublicKey},
			raw: func(t *testing.T) string {
				return signECDSAJWT(t, p384Priv, "ES384", base())
			},
			wantErr: true,
		},
		{
			name: "es512 header rejected by p384 key",
			keys: []crypto.PublicKey{&p384Priv.PublicKey},
			raw: func(t *testing.T) string {
				return signECDSAJWT(t, p521Priv, "ES512", base())
			},
			wantErr: true,
		},
		{
			name: "eddsa header over es384 signature rejected on mixed bundle",
			keys: []crypto.PublicKey{pub1, &p384Priv.PublicKey},
			raw: func(t *testing.T) string {
				return signECDSAJWT(t, p384Priv, "EdDSA", base())
			},
			wantErr: true,
		},
		{
			name: "ml-dsa-65 with non-empty context rejected",
			keys: []crypto.PublicKey{mldsa65Priv.Public()},
			raw: func(t *testing.T) string {
				headerJSON, err := json.Marshal(map[string]string{"alg": "ML-DSA-65", "typ": "JWT"})
				require.NoError(t, err)
				claimsJSON, err := json.Marshal(base())
				require.NoError(t, err)
				signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
				sig, err := mldsa65Priv.Sign(rand.Reader, []byte(signingInput), &mldsa.Options{Context: "non-empty"})
				require.NoError(t, err)
				return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
			},
			wantErr: true,
		},
		{
			name: "valid string audience",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				return signJWT(t, priv1, base())
			},
			wantSubject: "tenant-a",
		},
		{
			name: "valid array audience",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				c := base()
				c["aud"] = []string{"another-service", testAudience}
				return signJWT(t, priv1, c)
			},
			wantSubject: "tenant-a",
		},
		{
			name: "second of two keys accepted",
			keys: []crypto.PublicKey{pub1, pub2},
			raw: func(t *testing.T) string {
				return signJWT(t, priv2, base())
			},
			wantSubject: "tenant-a",
		},
		{
			name: "wrong issuer",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				c := base()
				c["iss"] = "someone-else"
				return signJWT(t, priv1, c)
			},
			wantErr: true,
		},
		{
			name: "wrong audience",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				c := base()
				c["aud"] = "another-service"
				return signJWT(t, priv1, c)
			},
			wantErr: true,
		},
		{
			name: "missing subject",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				c := base()
				delete(c, "sub")
				return signJWT(t, priv1, c)
			},
			wantErr: true,
		},
		{
			name: "missing expiry",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				c := base()
				delete(c, "exp")
				return signJWT(t, priv1, c)
			},
			wantErr: true,
		},
		{
			name: "expired beyond leeway",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				c := base()
				c["exp"] = float64(now.Add(-leeway - time.Second).Unix())
				return signJWT(t, priv1, c)
			},
			wantErr: true,
		},
		{
			name: "expired within leeway",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				c := base()
				c["exp"] = float64(now.Add(-leeway + time.Second).Unix())
				return signJWT(t, priv1, c)
			},
			wantSubject: "tenant-a",
		},
		{
			name: "not before in the future",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				c := base()
				c["nbf"] = float64(now.Add(leeway + time.Second).Unix())
				return signJWT(t, priv1, c)
			},
			wantErr: true,
		},
		{
			name: "not before within leeway",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				c := base()
				c["nbf"] = float64(now.Add(leeway - time.Second).Unix())
				return signJWT(t, priv1, c)
			},
			wantSubject: "tenant-a",
		},
		{
			name: "issued at in the future",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				c := base()
				c["iat"] = float64(now.Add(leeway + time.Second).Unix())
				return signJWT(t, priv1, c)
			},
			wantErr: true,
		},
		{
			name: "issued at within leeway",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				c := base()
				c["iat"] = float64(now.Add(leeway - time.Second).Unix())
				return signJWT(t, priv1, c)
			},
			wantSubject: "tenant-a",
		},
		{
			name: "alg none",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				return signJWTWithAlg(t, priv1, "none", base())
			},
			wantErr: true,
		},
		{
			name: "alg hs256",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				return signJWTWithAlg(t, priv1, "HS256", base())
			},
			wantErr: true,
		},
		{
			name: "tampered claims",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				return tamperClaims(t, signJWT(t, priv1, base()), func(c map[string]any) {
					c["sub"] = "tenant-b"
				})
			},
			wantErr: true,
		},
		{
			name: "signature from an unlisted key",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				return signJWT(t, unlisted, base())
			},
			wantErr: true,
		},
		{
			name: "malformed signature",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				return withSignature(t, signJWT(t, priv1, base()), "!!!")
			},
			wantErr: true,
		},
		{
			name: "not a jwt",
			keys: []crypto.PublicKey{pub1},
			raw: func(t *testing.T) string {
				return "a.b"
			},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v := NewVerifier(tc.keys, testIssuer, testAudience)
			v.now = func() time.Time { return now }
			raw := tc.raw(t)

			got, err := v.Verify(raw)
			if tc.wantErr {
				require.Error(t, err)
				require.ErrorIs(t, err, errInvalid)
				require.Nil(t, got)
				require.NotContains(t, err.Error(), raw)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, got)
			require.Equal(t, raw, got.Raw)
			require.Equal(t, tc.wantSubject, got.Subject)
			require.Equal(t, "jti-1", got.ID)
		})
	}
}

func TestBearerToken(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		value  string
		want   string
		wantOK bool
	}{
		{name: "bearer", value: "Bearer token-a", want: "token-a", wantOK: true},
		{name: "lowercase scheme", value: "bearer token-a", want: "token-a", wantOK: true},
		{name: "trims token", value: "Bearer   token-a  ", want: "token-a", wantOK: true},
		{name: "wrong scheme", value: "Basic token-a"},
		{name: "empty", value: ""},
		{name: "no token", value: "Bearer"},
		{name: "blank token", value: "Bearer   "},
		{name: "no scheme", value: "token-a"},
		{name: "tab separator", value: "Bearer\ttoken-a"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := BearerToken(tc.value)
			require.Equal(t, tc.wantOK, ok)
			require.Equal(t, tc.want, got)
		})
	}
}
