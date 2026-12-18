package sigstore

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	babelIntegrityHash = "sha512-PBD4t1z/yythmTKxpfqMBzoILri96GfWiGk/oB9N6D9dRdX+8MRgv7SWuS2JKGMgqzPv8OmCRjQndxa0y9km7Q=="
	babelRepoURL       = "git+https://github.com/babel/babel.git"
)

type synthEnv struct {
	rootCert     *x509.Certificate
	rootKey      *ecdsa.PrivateKey
	interCert    *x509.Certificate
	interKey     *ecdsa.PrivateKey
	leafCert     *x509.Certificate
	leafKey      *ecdsa.PrivateKey
	rekorKeyID   string
	rekorKeyIDB  []byte
	rekorPub     crypto.PublicKey
	rekorPriv    crypto.Signer
	rekorUseEd   bool
	trustedRoot  *TrustedRoot
	issuedAtUnix int64
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func buildSynthEnv(sourceRepoOID string, useEd25519Rekor bool) *synthEnv {
	now := time.Now().UTC().Truncate(time.Second)

	rootKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{"test-sigstore"}, CommonName: "test-root"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER := must(x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey))
	rootCert := must(x509.ParseCertificate(rootDER))

	interKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	interTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{Organization: []string{"test-sigstore"}, CommonName: "test-inter"},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	interDER := must(x509.CreateCertificate(rand.Reader, interTmpl, rootCert, &interKey.PublicKey, rootKey))
	interCert := must(x509.ParseCertificate(interDER))

	leafKey := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	var exts []pkix.Extension
	var uris []*url.URL
	if sourceRepoOID != "" {
		val := must(asn1.MarshalWithParams(sourceRepoOID, "utf8"))
		exts = append(exts, pkix.Extension{Id: oidSourceRepositoryURI, Value: val})

		issuer := githubOIDCIssuer
		sanPath := strings.TrimSuffix(sourceRepoOID, "/") + "/.github/workflows/release.yml@refs/tags/v1.0.0"
		if strings.Contains(strings.ToLower(sourceRepoOID), "gitlab.com") {
			issuer = gitlabOIDCIssuer
			sanPath = strings.TrimSuffix(sourceRepoOID, "/") + "/.gitlab-ci.yml@refs/tags/v1.0.0"
		}
		issVal := must(asn1.MarshalWithParams(issuer, "utf8"))
		exts = append(exts, pkix.Extension{Id: oidOIDCIssuerV2, Value: issVal})
		if u, err := url.Parse(sanPath); err == nil {
			uris = append(uris, u)
		}
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(3),
		NotBefore:       now.Add(-5 * time.Minute),
		NotAfter:        now.Add(5 * time.Minute),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		URIs:            uris,
		ExtraExtensions: exts,
	}
	leafDER := must(x509.CreateCertificate(rand.Reader, leafTmpl, interCert, &leafKey.PublicKey, interKey))
	leafCert := must(x509.ParseCertificate(leafDER))

	var rekorPub crypto.PublicKey
	var rekorPriv crypto.Signer
	if useEd25519Rekor {
		pub, priv, gErr := ed25519.GenerateKey(rand.Reader)
		if gErr != nil {
			panic(gErr)
		}
		rekorPub = pub
		rekorPriv = priv
	} else {
		rk := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		rekorPub = &rk.PublicKey
		rekorPriv = rk
	}
	pkixDER := must(x509.MarshalPKIXPublicKey(rekorPub))
	keyID := sha256.Sum256(pkixDER)
	keyIDB64 := base64.StdEncoding.EncodeToString(keyID[:])

	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	inters := x509.NewCertPool()
	inters.AddCert(interCert)

	return &synthEnv{
		rootCert:    rootCert,
		rootKey:     rootKey,
		interCert:   interCert,
		interKey:    interKey,
		leafCert:    leafCert,
		leafKey:     leafKey,
		rekorKeyID:  keyIDB64,
		rekorKeyIDB: keyID[:],
		rekorPub:    rekorPub,
		rekorPriv:   rekorPriv,
		rekorUseEd:  useEd25519Rekor,
		trustedRoot: &TrustedRoot{
			CAs: []fulcioCAEntry{{
				Roots:         roots,
				Intermediates: inters,
				ValidFor:      validWindow{Start: now.Add(-24 * time.Hour), End: now.Add(24 * time.Hour)},
			}},
			RekorKeys: map[string]rekorKeyEntry{
				keyIDB64: {Key: rekorPub, ValidFor: validWindow{Start: now.Add(-24 * time.Hour), End: now.Add(24 * time.Hour)}},
			},
		},
		issuedAtUnix: now.Unix(),
	}
}

func newSynthEnv(t *testing.T, sourceRepoOID string, useEd25519Rekor bool) *synthEnv {
	t.Helper()
	return buildSynthEnv(sourceRepoOID, useEd25519Rekor)
}

func makeIntegrityHash(data []byte) (integrity string, sha512Hex string) {
	sum := sha512.Sum512(data)
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:]), hex.EncodeToString(sum[:])
}

func (e *synthEnv) signBundleRaw(pkgPurl, sha512Hex, workflowRepo string, bundleV02 bool, rekorKind string) []byte {
	stmt := map[string]any{
		"_type":         inTotoStatementV1,
		"predicateType": slsaProvenanceV1,
		"subject": []map[string]any{
			{
				"name":   pkgPurl,
				"digest": map[string]string{"sha512": sha512Hex},
			},
		},
		"predicate": map[string]any{
			"buildDefinition": map[string]any{
				"externalParameters": map[string]any{
					"workflow": map[string]any{
						"repository": workflowRepo,
					},
				},
			},
		},
	}
	payloadBytes := must(json.Marshal(stmt))
	pae := buildDSSEPAE(inTotoPayloadType, payloadBytes)
	paeSum := sha256.Sum256(pae)
	sigDER := must(ecdsa.SignASN1(rand.Reader, e.leafKey, paeSum[:]))
	sigB64 := base64.StdEncoding.EncodeToString(sigDER)
	payloadHash := sha256.Sum256(payloadBytes)
	payloadHashHex := hex.EncodeToString(payloadHash[:])
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.leafCert.Raw})
	leafPEMB64 := base64.StdEncoding.EncodeToString(leafPEM)

	var cbObj map[string]any
	if rekorKind == "intoto" {
		cbObj = map[string]any{
			"apiVersion": "0.0.2",
			"kind":       "intoto",
			"spec": map[string]any{
				"content": map[string]any{
					"payloadHash": map[string]string{
						"algorithm": "sha256",
						"value":     payloadHashHex,
					},
					"envelope": map[string]any{
						"signatures": []map[string]string{
							{"sig": sigB64, "publicKey": leafPEMB64},
						},
					},
				},
			},
		}
	} else {
		cbObj = map[string]any{
			"apiVersion": "0.0.1",
			"kind":       "dsse",
			"spec": map[string]any{
				"payloadHash": map[string]string{
					"algorithm": "sha256",
					"value":     payloadHashHex,
				},
				"signatures": []map[string]string{
					{"signature": sigB64, "verifier": leafPEMB64},
				},
			},
		}
	}
	cbRaw := must(json.Marshal(cbObj))
	cbB64 := base64.StdEncoding.EncodeToString(cbRaw)
	set := e.signSETRaw(cbB64, e.issuedAtUnix, 42)

	vm := map[string]any{
		"tlogEntries": []map[string]any{
			{
				"logIndex":          "42",
				"integratedTime":    e.issuedAtUnix,
				"logId":             map[string]string{"keyId": e.rekorKeyID},
				"canonicalizedBody": cbB64,
				"inclusionPromise": map[string]string{
					"signedEntryTimestamp": set,
				},
			},
		},
	}
	if bundleV02 {
		vm["x509CertificateChain"] = map[string]any{
			"certificates": []map[string]string{
				{"rawBytes": base64.StdEncoding.EncodeToString(e.leafCert.Raw)},
			},
		}
	} else {
		vm["certificate"] = map[string]string{
			"rawBytes": base64.StdEncoding.EncodeToString(e.leafCert.Raw),
		}
	}

	bundle := map[string]any{
		"verificationMaterial": vm,
		"dsseEnvelope": map[string]any{
			"payloadType": inTotoPayloadType,
			"payload":     base64.StdEncoding.EncodeToString(payloadBytes),
			"signatures":  []map[string]string{{"sig": sigB64}},
		},
	}
	return must(json.Marshal(bundle))
}

func (e *synthEnv) signBundle(t *testing.T, pkgPurl, sha512Hex, workflowRepo string, bundleV02 bool, rekorKind string) []byte {
	t.Helper()
	return e.signBundleRaw(pkgPurl, sha512Hex, workflowRepo, bundleV02, rekorKind)
}

func (e *synthEnv) signSETRaw(cbB64 string, integratedTime, logIndex int64) string {
	canonical := []byte(`{"body":"` + cbB64 + `","integratedTime":` + jsonInt(integratedTime) + `,"logID":"` + hex.EncodeToString(e.rekorKeyIDB) + `","logIndex":` + jsonInt(logIndex) + `}`)
	var sig []byte
	if e.rekorUseEd {
		sig = ed25519.Sign(e.rekorPriv.(ed25519.PrivateKey), canonical)
	} else {
		sum := sha256.Sum256(canonical)
		sig = must(ecdsa.SignASN1(rand.Reader, e.rekorPriv.(*ecdsa.PrivateKey), sum[:]))
	}
	return base64.StdEncoding.EncodeToString(sig)
}

func (e *synthEnv) signSET(t *testing.T, cbB64 string, integratedTime, logIndex int64) string {
	t.Helper()
	return e.signSETRaw(cbB64, integratedTime, logIndex)
}

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestDefaultTrustedRoot_LoadsEmbeddedPublicGood(t *testing.T) {
	root, err := DefaultTrustedRoot()
	if err != nil {
		t.Fatalf("DefaultTrustedRoot failed: %v", err)
	}
	if len(root.CAs) < 2 {
		t.Fatalf("expected >= 2 Fulcio CA entries, got %d", len(root.CAs))
	}
	const rekorV1KeyID = "wNI9atQGlz+VWfO6LRygH4QUfY/8W4RFwiT5i5WRgB0="
	if _, ok := root.RekorKeys[rekorV1KeyID]; !ok {
		t.Fatalf("expected embedded Rekor v1 ECDSA P-256 key %q to be loaded", rekorV1KeyID)
	}
}

func TestVerifyGoldenBabelParser72921(t *testing.T) {
	if os.Getenv("ARGUS_LIVE_SIGSTORE_TEST") != "1" {
		t.Skip("set ARGUS_LIVE_SIGSTORE_TEST=1 to run live npm Sigstore golden verification")
	}
	v, err := NewHTTPVerifier(nil, nil)
	if err != nil {
		t.Fatalf("NewHTTPVerifier failed: %v", err)
	}
	const attestURL = "https://registry.npmjs.org/-/npm/v1/attestations/@babel%2fparser@7.29.21"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	res, err := v.VerifyNPMAttestation(ctx, attestURL, "@babel/parser", "7.29.21", babelIntegrityHash, babelRepoURL)
	if err != nil {
		t.Fatalf("live VerifyNPMAttestation @babel/parser@7.29.21 failed: %v", err)
	}
	if !res.Verified || !res.RepoBound {
		t.Fatalf("expected Verified=true RepoBound=true, got %+v", res)
	}
	if res.SourceRepository != "https://github.com/babel/babel" {
		t.Fatalf("unexpected SourceRepository: %q", res.SourceRepository)
	}

	// Explicit :443 port must still bind cleanly.
	withPort, err := v.VerifyNPMAttestation(ctx, attestURL, "@babel/parser", "7.29.21", babelIntegrityHash, "https://github.com:443/babel/babel.git")
	if err != nil || !withPort.Verified || !withPort.RepoBound {
		t.Fatalf("expected explicit :443 URL to bind, got res=%+v err=%v", withPort, err)
	}

	// Mismatched declared repo must stay Verified=true with RepoBound=false.
	mismatch, err := v.VerifyNPMAttestation(ctx, attestURL, "@babel/parser", "7.29.21", babelIntegrityHash, "https://github.com/facebook/react")
	if err != nil {
		t.Fatalf("live VerifyNPMAttestation mismatch repo unexpectedly errored: %v", err)
	}
	if !mismatch.Verified || mismatch.RepoBound {
		t.Fatalf("expected Verified=true RepoBound=false on spoofed repo URL, got %+v", mismatch)
	}
}

func TestVerifyBundle_SyntheticV03DSSE_ECDSA(t *testing.T) {
	env := newSynthEnv(t, "https://github.com/acme/widget", false)
	integ, hex512 := makeIntegrityHash([]byte("tarball-bytes"))
	bundle := env.signBundle(t, "pkg:npm/%40acme/widget@1.2.3", hex512, "https://github.com/acme/widget", false, "dsse")

	res, err := VerifyBundle(env.trustedRoot, bundle, "@acme/widget", "1.2.3", integ, "git+https://github.com/acme/widget.git")
	if err != nil {
		t.Fatalf("expected valid v0.3 DSSE bundle, got error: %v", err)
	}
	if !res.Verified || !res.RepoBound || res.SourceRepository != "https://github.com/acme/widget" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestVerifyBundle_SyntheticV02Intoto_Ed25519(t *testing.T) {
	env := newSynthEnv(t, "https://github.com/acme/lib", true)
	integ, hex512 := makeIntegrityHash([]byte("lib-tarball"))
	bundle := env.signBundle(t, "pkg:npm/lib@2.0.0", hex512, "https://github.com/acme/lib", true, "intoto")

	res, err := VerifyBundle(env.trustedRoot, bundle, "lib", "2.0.0", integ, "https://github.com/acme/lib")
	if err != nil {
		t.Fatalf("expected valid v0.2 intoto Ed25519 bundle, got error: %v", err)
	}
	if !res.Verified || !res.RepoBound {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestVerifyNPMAttestation_HTTP(t *testing.T) {
	env := newSynthEnv(t, "https://github.com/acme/http-pkg", false)
	integ, hex512 := makeIntegrityHash([]byte("http-pkg"))
	bundle := env.signBundle(t, "pkg:npm/http-pkg@1.0.0", hex512, "https://github.com/acme/http-pkg", false, "dsse")
	payload, _ := json.Marshal(map[string]any{
		"attestations": []map[string]any{
			{"predicateType": slsaProvenanceV1, "bundle": json.RawMessage(bundle)},
		},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	v, err := NewHTTPVerifier(srv.Client(), env.trustedRoot)
	if err != nil {
		t.Fatal(err)
	}
	res, err := v.VerifyNPMAttestation(context.Background(), srv.URL+"/attestations", "http-pkg", "1.0.0", integ, "https://github.com/acme/http-pkg")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.Verified || !res.RepoBound || res.Degraded {
		t.Fatalf("unexpected result: %+v", res)
	}
}
