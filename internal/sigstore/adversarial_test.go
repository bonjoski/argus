package sigstore

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func mutateJSON(t *testing.T, raw []byte, fn func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestAdversarial_VerifyBundleRejections(t *testing.T) {
	env := newSynthEnv(t, "https://github.com/acme/widget", false)
	otherEnv := newSynthEnv(t, "https://github.com/evil/other", false)
	nonHTTPSOID := newSynthEnv(t, "git+ssh://git@github.com/acme/widget.git", false)
	missingOID := newSynthEnv(t, "", false)
	integ, hex512 := makeIntegrityHash([]byte("good-tarball"))
	badInteg, _ := makeIntegrityHash([]byte("evil-tarball"))
	valid := env.signBundle(t, "pkg:npm/%40acme/widget@1.2.3", hex512, "https://github.com/acme/widget", false, "dsse")

	tests := []struct {
		name      string
		root      *TrustedRoot
		bundle    []byte
		pkg       string
		ver       string
		integrity string
		declared  string
	}{
		{
			name: "forged DSSE signature",
			root: env.trustedRoot,
			bundle: mutateJSON(t, valid, func(m map[string]any) {
				dsse := m["dsseEnvelope"].(map[string]any)
				dsse["signatures"] = []map[string]string{{"sig": base64.StdEncoding.EncodeToString([]byte("forged"))}}
			}),
			pkg: "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name: "modified DSSE payload",
			root: env.trustedRoot,
			bundle: mutateJSON(t, valid, func(m map[string]any) {
				dsse := m["dsseEnvelope"].(map[string]any)
				raw, _ := base64.StdEncoding.DecodeString(dsse["payload"].(string))
				dsse["payload"] = base64.StdEncoding.EncodeToString(bytes.Replace(raw, []byte("1.2.3"), []byte("9.9.9"), 1))
			}),
			pkg: "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name:   "untrusted Fulcio CA",
			root:   otherEnv.trustedRoot,
			bundle: valid,
			pkg:    "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name: "expired integratedTime outside Fulcio cert window",
			root: env.trustedRoot,
			bundle: mutateJSON(t, valid, func(m map[string]any) {
				vm := m["verificationMaterial"].(map[string]any)
				tl := vm["tlogEntries"].([]any)[0].(map[string]any)
				future := env.issuedAtUnix + 3600
				tl["integratedTime"] = future
				ip := tl["inclusionPromise"].(map[string]any)
				ip["signedEntryTimestamp"] = env.signSET(t, tl["canonicalizedBody"].(string), future, 42)
			}),
			pkg: "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name: "retired CA validFor window rejected even while X.509 cert is valid",
			root: &TrustedRoot{
				CAs: []fulcioCAEntry{{
					Roots:         env.trustedRoot.CAs[0].Roots,
					Intermediates: env.trustedRoot.CAs[0].Intermediates,
					ValidFor:      validWindow{End: time.Unix(env.issuedAtUnix-60, 0).UTC()},
				}},
				RekorKeys: env.trustedRoot.RekorKeys,
			},
			bundle: valid,
			pkg:    "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name: "forged Rekor SET",
			root: env.trustedRoot,
			bundle: mutateJSON(t, valid, func(m map[string]any) {
				vm := m["verificationMaterial"].(map[string]any)
				tl := vm["tlogEntries"].([]any)[0].(map[string]any)
				tl["inclusionPromise"].(map[string]any)["signedEntryTimestamp"] = base64.StdEncoding.EncodeToString([]byte("bad-set"))
			}),
			pkg: "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name: "missing inclusionPromise",
			root: env.trustedRoot,
			bundle: mutateJSON(t, valid, func(m map[string]any) {
				vm := m["verificationMaterial"].(map[string]any)
				tl := vm["tlogEntries"].([]any)[0].(map[string]any)
				delete(tl, "inclusionPromise")
			}),
			pkg: "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name: "Rekor canonicalizedBody transplant (different payload hash)",
			root: env.trustedRoot,
			bundle: mutateJSON(t, valid, func(m map[string]any) {
				vm := m["verificationMaterial"].(map[string]any)
				tl := vm["tlogEntries"].([]any)[0].(map[string]any)
				cbRaw, _ := base64.StdEncoding.DecodeString(tl["canonicalizedBody"].(string))
				var cb map[string]any
				_ = json.Unmarshal(cbRaw, &cb)
				fakeHash := sha256.Sum256([]byte("other-payload"))
				cb["spec"].(map[string]any)["payloadHash"].(map[string]any)["value"] = hex.EncodeToString(fakeHash[:])
				newCB, _ := json.Marshal(cb)
				newCBB64 := base64.StdEncoding.EncodeToString(newCB)
				tl["canonicalizedBody"] = newCBB64
				tl["inclusionPromise"].(map[string]any)["signedEntryTimestamp"] = env.signSET(t, newCBB64, env.issuedAtUnix, 42)
			}),
			pkg: "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name: "Rekor canonicalizedBody transplant (different leaf cert)",
			root: env.trustedRoot,
			bundle: mutateJSON(t, valid, func(m map[string]any) {
				vm := m["verificationMaterial"].(map[string]any)
				tl := vm["tlogEntries"].([]any)[0].(map[string]any)
				cbRaw, _ := base64.StdEncoding.DecodeString(tl["canonicalizedBody"].(string))
				var cb map[string]any
				_ = json.Unmarshal(cbRaw, &cb)
				sig := cb["spec"].(map[string]any)["signatures"].([]any)[0].(map[string]any)
				sig["verifier"] = base64.StdEncoding.EncodeToString(otherEnv.leafCert.Raw)
				newCB, _ := json.Marshal(cb)
				newCBB64 := base64.StdEncoding.EncodeToString(newCB)
				tl["canonicalizedBody"] = newCBB64
				tl["inclusionPromise"].(map[string]any)["signedEntryTimestamp"] = env.signSET(t, newCBB64, env.issuedAtUnix, 42)
			}),
			pkg: "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name:   "tarball sha512 mismatch",
			root:   env.trustedRoot,
			bundle: valid,
			pkg:    "@acme/widget", ver: "1.2.3", integrity: badInteg, declared: "https://github.com/acme/widget",
		},
		{
			name:   "purl package mismatch",
			root:   env.trustedRoot,
			bundle: valid,
			pkg:    "@acme/other", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name:   "purl version mismatch",
			root:   env.trustedRoot,
			bundle: valid,
			pkg:    "@acme/widget", ver: "1.2.4", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name:   "Fulcio OID vs SLSA workflow.repository split-brain",
			root:   env.trustedRoot,
			bundle: env.signBundle(t, "pkg:npm/%40acme/widget@1.2.3", hex512, "https://github.com/evil/spoofed", false, "dsse"),
			pkg:    "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name:   "non-https Fulcio OID prefix rejected",
			root:   nonHTTPSOID.trustedRoot,
			bundle: nonHTTPSOID.signBundle(t, "pkg:npm/%40acme/widget@1.2.3", hex512, "https://github.com/acme/widget", false, "dsse"),
			pkg:    "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name:   "missing Fulcio OID extension",
			root:   missingOID.trustedRoot,
			bundle: missingOID.signBundle(t, "pkg:npm/%40acme/widget@1.2.3", hex512, "https://github.com/acme/widget", false, "dsse"),
			pkg:    "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name: "whitespace in canonicalizedBody rejected",
			root: env.trustedRoot,
			bundle: mutateJSON(t, valid, func(m map[string]any) {
				vm := m["verificationMaterial"].(map[string]any)
				tl := vm["tlogEntries"].([]any)[0].(map[string]any)
				tl["canonicalizedBody"] = tl["canonicalizedBody"].(string) + "\n"
			}),
			pkg: "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
		{
			name: "excessive DSSE signatures rejected",
			root: env.trustedRoot,
			bundle: mutateJSON(t, valid, func(m map[string]any) {
				sigs := make([]map[string]string, maxDSSESignatures+1)
				for i := range sigs {
					sigs[i] = map[string]string{"sig": "AAAA"}
				}
				m["dsseEnvelope"].(map[string]any)["signatures"] = sigs
			}),
			pkg: "@acme/widget", ver: "1.2.3", integrity: integ, declared: "https://github.com/acme/widget",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := VerifyBundle(tc.root, tc.bundle, tc.pkg, tc.ver, tc.integrity, tc.declared)
			if err == nil && res != nil && res.Verified {
				t.Fatalf("expected verification failure for %s, got Verified=true (%+v)", tc.name, res)
			}
		})
	}

	// Verify OID repo mismatch returns Verified=true with RepoBound=false.
	res, err := VerifyBundle(env.trustedRoot, valid, "@acme/widget", "1.2.3", integ, "https://github.com/victim/repo")
	if err != nil {
		t.Fatalf("unexpected error on declared repo mismatch: %v", err)
	}
	if !res.Verified || res.RepoBound {
		t.Fatalf("expected Verified=true RepoBound=false, got %+v", res)
	}
}

func TestAdversarial_GitLabNestedSubgroupNoCollision(t *testing.T) {
	env := newSynthEnv(t, "https://gitlab.com/org/sub/evil-pkg", false)
	integ, hex512 := makeIntegrityHash([]byte("gitlab-tarball"))
	bundle := env.signBundle(t, "pkg:npm/%40org/evil-pkg@1.0.0", hex512, "https://gitlab.com/org/sub/evil-pkg", false, "dsse")

	// Exact subgroup match must bind.
	same, err := VerifyBundle(env.trustedRoot, bundle, "@org/evil-pkg", "1.0.0", integ, "git+https://gitlab.com/org/sub/evil-pkg.git")
	if err != nil || !same.Verified || !same.RepoBound {
		t.Fatalf("expected exact GitLab subgroup match to bind, got res=%+v err=%v", same, err)
	}
	if same.SourceRepository != "https://gitlab.com/org/sub/evil-pkg" {
		t.Fatalf("expected full GitLab subgroup path preserved, got %q", same.SourceRepository)
	}

	// Sibling repo under same subgroup MUST NOT collide (RepoBound must be false).
	sibling, err := VerifyBundle(env.trustedRoot, bundle, "@org/evil-pkg", "1.0.0", integ, "https://gitlab.com/org/sub/legit-pkg")
	if err != nil {
		t.Fatalf("unexpected error on GitLab sibling repo mismatch: %v", err)
	}
	if !sibling.Verified || sibling.RepoBound {
		t.Fatalf("SECURITY BYPASS: GitLab nested subgroup collided! got %+v", sibling)
	}
}

func TestAdversarial_ParseTrustedRoot_KeyIDMismatch(t *testing.T) {
	env := newSynthEnv(t, "https://github.com/acme/widget", false)
	rk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkDER, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	badRoot, _ := json.Marshal(map[string]any{
		"certificateAuthorities": []map[string]any{
			{"certChain": map[string]any{"certificates": []map[string]string{{"rawBytes": base64.StdEncoding.EncodeToString(env.rootCert.Raw)}}}},
		},
		"tlogs": []map[string]any{
			{
				"logId":     map[string]string{"keyId": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))},
				"publicKey": map[string]string{"rawBytes": base64.StdEncoding.EncodeToString(pkDER)},
			},
		},
	})
	if _, err := ParseTrustedRoot(badRoot); err == nil {
		t.Fatalf("expected ParseTrustedRoot to reject mismatched Rekor logId.keyId")
	}
}

func TestAdversarial_HTTPGuards(t *testing.T) {
	env := newSynthEnv(t, "https://github.com/acme/widget", false)
	vProd, err := NewHTTPVerifier(nil, env.trustedRoot)
	if err != nil {
		t.Fatal(err)
	}
	badURLs := []string{
		"http://registry.npmjs.org/-/npm/v1/attestations/pkg@1.0.0",
		"https://evil.example.com/-/npm/v1/attestations/pkg@1.0.0",
		"https://registry.npmjs.org.evil.com/-/npm/v1/attestations/pkg@1.0.0",
		"https://user:pass@registry.npmjs.org/-/npm/v1/attestations/pkg@1.0.0",
		"https://registry.npmjs.org/-/npm/v1/attestations/pkg@1.0.0\r\nX-Inject: 1",
		"https://registry.npmjs.org:8443/-/npm/v1/attestations/pkg@1.0.0",
		"https://registry.npmjs.org/other-path/pkg@1.0.0",
		"https://registry.npmjs.org/-/npm/v1/attestations/../other",
	}
	for _, u := range badURLs {
		res, err := vProd.VerifyNPMAttestation(context.Background(), u, "pkg", "1.0.0", "sha512-x", "https://github.com/acme/widget")
		if err == nil || (res != nil && res.Verified) {
			t.Fatalf("expected URL %q to be rejected, got res=%+v err=%v", u, res, err)
		}
	}

	// Production CheckRedirect must reject redirecting away from registry.npmjs.org.
	redirReq, _ := http.NewRequest(http.MethodGet, "https://evil.example.com/-/npm/v1/attestations/pkg@1.0.0", nil)
	origReq, _ := http.NewRequest(http.MethodGet, "https://registry.npmjs.org/-/npm/v1/attestations/pkg@1.0.0", nil)
	if err := vProd.client.CheckRedirect(redirReq, []*http.Request{origReq}); err == nil {
		t.Fatalf("expected production CheckRedirect to reject redirect to evil.example.com")
	}

	// Oversize response > 2 MiB fails closed.
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("a"), maxAttestationBytes+16))
	}))
	defer bigSrv.Close()
	vBig, _ := NewHTTPVerifier(bigSrv.Client(), env.trustedRoot)
	res, err := vBig.VerifyNPMAttestation(context.Background(), bigSrv.URL, "pkg", "1.0.0", "sha512-x", "")
	if err == nil || res.Verified || res.Degraded {
		t.Fatalf("expected oversize fail-closed error, got res=%+v err=%v", res, err)
	}

	// HTTP 404/410 fails closed (NOT Degraded).
	for _, code := range []int{http.StatusNotFound, http.StatusGone} {
		notFoundSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		vNF, _ := NewHTTPVerifier(notFoundSrv.Client(), env.trustedRoot)
		res, err = vNF.VerifyNPMAttestation(context.Background(), notFoundSrv.URL, "pkg", "1.0.0", "sha512-x", "")
		notFoundSrv.Close()
		if err == nil || res.Degraded || res.Verified {
			t.Fatalf("expected fail-closed non-degraded error on HTTP %d, got res=%+v err=%v", code, res, err)
		}
	}

	// HTTP 500 returns Degraded=true.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer errSrv.Close()
	vErr, _ := NewHTTPVerifier(errSrv.Client(), env.trustedRoot)
	res, err = vErr.VerifyNPMAttestation(context.Background(), errSrv.URL, "pkg", "1.0.0", "sha512-x", "")
	if err != nil || !res.Degraded || res.Verified {
		t.Fatalf("expected Degraded=true on HTTP 500, got res=%+v err=%v", res, err)
	}
}

func FuzzVerifyBundle(f *testing.F) {
	env := buildSynthEnv("https://github.com/acme/fuzz", false)
	integ, hex512 := makeIntegrityHash([]byte("fuzz-tarball"))
	seed := env.signBundleRaw("pkg:npm/fuzz@0.0.1", hex512, "https://github.com/acme/fuzz", false, "dsse")
	f.Add(seed, "fuzz", "0.0.1", integ, "https://github.com/acme/fuzz")
	f.Add([]byte("{}"), "a", "1.0.0", "sha512-bad", "https://github.com/a/b")
	f.Fuzz(func(t *testing.T, bundle []byte, pkg, ver, hash, repo string) {
		res, err := VerifyBundle(env.trustedRoot, bundle, pkg, ver, hash, repo)
		if err == nil && res == nil {
			t.Fatal("nil result with nil error")
		}
		if err != nil && res != nil && res.Verified {
			t.Fatal("Verified=true returned alongside non-nil error")
		}
	})
}
