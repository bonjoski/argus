package sigstore

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"bonjoski/argus/internal/vcs"
)

//go:embed trusted_root.json
var defaultTrustedRootJSON []byte

const (
	maxAttestationBytes = 2 * 1024 * 1024 // 2 MiB hard ceiling
	maxAttestations     = 16
	maxDSSESignatures   = 8
	maxTLogEntries      = 8
	maxSubjects         = 64
	attestPathPrefix    = "/-/npm/v1/attestations/"
	inTotoPayloadType   = "application/vnd.in-toto+json"
	slsaProvenanceV1    = "https://slsa.dev/provenance/v1"
	inTotoStatementV1   = "https://in-toto.io/Statement/v1"
	inTotoStatementV01  = "https://in-toto.io/Statement/v0.1"
	githubOIDCIssuer    = "https://token.actions.githubusercontent.com"
	gitlabOIDCIssuer    = "https://gitlab.com"
)

var (
	oidOIDCIssuerV1        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidOIDCIssuerV2        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidSourceRepositoryURI = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	safeRepoSegRe          = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// Verifier verifies npm Sigstore provenance attestation bundles.
type Verifier interface {
	VerifyNPMAttestation(ctx context.Context, attestURL, pkgName, version, integrityHash, declaredRepoURL string) (*Result, error)
}

// Result describes the outcome of verifying an npm Sigstore attestation bundle.
type Result struct {
	Verified         bool
	SourceRepository string
	RepoBound        bool
	Degraded         bool
}

type validWindow struct {
	Start time.Time
	End   time.Time
}

func (w validWindow) contains(t time.Time) bool {
	if !w.Start.IsZero() && t.Before(w.Start) {
		return false
	}
	if !w.End.IsZero() && t.After(w.End) {
		return false
	}
	return true
}

type fulcioCAEntry struct {
	Roots         *x509.CertPool
	Intermediates *x509.CertPool
	ValidFor      validWindow
}

type rekorKeyEntry struct {
	Key      crypto.PublicKey
	ValidFor validWindow
}

// TrustedRoot holds Sigstore Fulcio CA entries and Rekor transparency log keys with validity windows.
type TrustedRoot struct {
	CAs       []fulcioCAEntry
	RekorKeys map[string]rekorKeyEntry
}

type rawValidFor struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

func parseValidWindow(raw rawValidFor) (validWindow, error) {
	var w validWindow
	if raw.Start != "" {
		t, err := time.Parse(time.RFC3339Nano, raw.Start)
		if err != nil {
			return w, fmt.Errorf("parse validFor.start %q: %w", raw.Start, err)
		}
		w.Start = t.UTC()
	}
	if raw.End != "" {
		t, err := time.Parse(time.RFC3339Nano, raw.End)
		if err != nil {
			return w, fmt.Errorf("parse validFor.end %q: %w", raw.End, err)
		}
		w.End = t.UTC()
	}
	return w, nil
}

type trustedRootDoc struct {
	CertificateAuthorities []struct {
		ValidFor  rawValidFor `json:"validFor"`
		CertChain struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"certChain"`
	} `json:"certificateAuthorities"`
	TLogs []struct {
		LogID struct {
			KeyID string `json:"keyId"`
		} `json:"logId"`
		PublicKey struct {
			RawBytes   string      `json:"rawBytes"`
			KeyDetails string      `json:"keyDetails"`
			ValidFor   rawValidFor `json:"validFor"`
		} `json:"publicKey"`
	} `json:"tlogs"`
}

// DefaultTrustedRoot parses the embedded Sigstore Public Good trusted_root.json.
func DefaultTrustedRoot() (*TrustedRoot, error) {
	return ParseTrustedRoot(defaultTrustedRootJSON)
}

// ParseTrustedRoot parses a Sigstore trusted_root.json document, preserving per-CA and per-tlog
// validFor windows and validating that each Rekor logId.keyId equals base64(sha256(keyDER)).
func ParseTrustedRoot(raw []byte) (*TrustedRoot, error) {
	var doc trustedRootDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse sigstore trusted root: %w", err)
	}

	cas := make([]fulcioCAEntry, 0, len(doc.CertificateAuthorities))
	for _, ca := range doc.CertificateAuthorities {
		win, err := parseValidWindow(ca.ValidFor)
		if err != nil {
			return nil, fmt.Errorf("Fulcio CA validFor: %w", err)
		}
		roots := x509.NewCertPool()
		intermediates := x509.NewCertPool()
		hasRoot := false
		for _, c := range ca.CertChain.Certificates {
			der, decErr := decodeStrictBase64(c.RawBytes)
			if decErr != nil {
				return nil, fmt.Errorf("decode Fulcio CA certificate: %w", decErr)
			}
			cert, parseErr := x509.ParseCertificate(der)
			if parseErr != nil {
				return nil, fmt.Errorf("parse Fulcio CA certificate: %w", parseErr)
			}
			if cert.IsCA && bytes.Equal(cert.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(cert) == nil {
				roots.AddCert(cert)
				hasRoot = true
			} else {
				intermediates.AddCert(cert)
			}
		}
		if hasRoot {
			cas = append(cas, fulcioCAEntry{
				Roots:         roots,
				Intermediates: intermediates,
				ValidFor:      win,
			})
		}
	}
	if len(cas) == 0 {
		return nil, fmt.Errorf("sigstore trusted root contains no Fulcio root certificates")
	}

	rekorKeys := make(map[string]rekorKeyEntry, len(doc.TLogs))
	for _, tl := range doc.TLogs {
		if tl.LogID.KeyID == "" || tl.PublicKey.RawBytes == "" {
			continue
		}
		win, err := parseValidWindow(tl.PublicKey.ValidFor)
		if err != nil {
			return nil, fmt.Errorf("Rekor tlog validFor: %w", err)
		}
		keyDER, err := decodeStrictBase64(tl.PublicKey.RawBytes)
		if err != nil {
			return nil, fmt.Errorf("decode Rekor public key: %w", err)
		}
		expectedKeyID := sha256.Sum256(keyDER)
		gotKeyID, err := decodeStrictBase64(tl.LogID.KeyID)
		if err != nil {
			return nil, fmt.Errorf("decode Rekor logId.keyId %q: %w", tl.LogID.KeyID, err)
		}
		pub, err := x509.ParsePKIXPublicKey(keyDER)
		if err != nil {
			return nil, fmt.Errorf("parse Rekor public key: %w", err)
		}
		if !bytes.Equal(gotKeyID, expectedKeyID[:]) {
			// Rekor v2 tile logs derive logId from C2SP signed-note key IDs rather than sha256(keyDER);
			// exclude them from Rekor v1 SET verification rather than failing to load trusted_root.json.
			if tl.PublicKey.KeyDetails == "PKIX_ED25519" {
				continue
			}
			return nil, fmt.Errorf("Rekor logId.keyId %q does not match SHA-256 of public key", tl.LogID.KeyID)
		}
		rekorKeys[tl.LogID.KeyID] = rekorKeyEntry{
			Key:      pub,
			ValidFor: win,
		}
	}
	if len(rekorKeys) == 0 {
		return nil, fmt.Errorf("sigstore trusted root contains no Rekor public keys")
	}

	return &TrustedRoot{
		CAs:       cas,
		RekorKeys: rekorKeys,
	}, nil
}

// HTTPVerifier fetches npm attestation endpoints over a pinned, SSRF-hardened HTTPS client.
type HTTPVerifier struct {
	client                  *http.Client
	root                    *TrustedRoot
	allowedHosts            map[string]bool
	allowInsecureTestClient bool
}

// NewHTTPVerifier constructs a new HTTPVerifier. Passing nil client uses vcs.NewSafeHTTPClient
// pinned strictly to https://registry.npmjs.org/-/npm/v1/attestations/ (including redirects);
// passing a non-nil client enables httptest usage.
func NewHTTPVerifier(client *http.Client, root *TrustedRoot) (*HTTPVerifier, error) {
	if root == nil {
		var err error
		root, err = DefaultTrustedRoot()
		if err != nil {
			return nil, err
		}
	}
	allowed := map[string]bool{"registry.npmjs.org": true}
	if client == nil {
		safeClient := vcs.NewSafeHTTPClient(1500 * time.Millisecond)
		v := &HTTPVerifier{
			client:                  safeClient,
			root:                    root,
			allowedHosts:            allowed,
			allowInsecureTestClient: false,
		}
		safeClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return fmt.Errorf("excessive attestation redirects")
			}
			if err := v.validateAttestURL(req.URL.String()); err != nil {
				return fmt.Errorf("refusing attestation redirect: %w", err)
			}
			if len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
				req.Header.Del("Authorization")
			}
			return nil
		}
		return v, nil
	}
	return &HTTPVerifier{
		client:                  client,
		root:                    root,
		allowedHosts:            allowed,
		allowInsecureTestClient: true,
	}, nil
}

type npmAttestationsResponse struct {
	Attestations []struct {
		PredicateType string          `json:"predicateType"`
		Bundle        json.RawMessage `json:"bundle"`
	} `json:"attestations"`
}

func (v *HTTPVerifier) validateAttestURL(raw string) error {
	if raw == "" || len(raw) > 2048 {
		return fmt.Errorf("invalid attestation URL length")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x21 || raw[i] == 0x7f {
			return fmt.Errorf("invalid control or whitespace character in attestation URL")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid attestation URL: %w", err)
	}
	if u.User != nil {
		return fmt.Errorf("userinfo credentials forbidden in attestation URL")
	}
	if !v.allowInsecureTestClient {
		if !strings.EqualFold(u.Scheme, "https") {
			return fmt.Errorf("non-HTTPS attestation URL rejected")
		}
		if !v.allowedHosts[strings.ToLower(u.Hostname())] {
			return fmt.Errorf("untrusted attestation host %q rejected", u.Hostname())
		}
		if p := u.Port(); p != "" && p != "443" {
			return fmt.Errorf("non-standard port %q rejected on attestation URL", p)
		}
		if !strings.HasPrefix(u.Path, attestPathPrefix) || strings.Contains(u.Path, "..") || strings.Contains(strings.ToLower(u.RawPath), "%2e") {
			return fmt.Errorf("unexpected attestation URL path %q", u.Path)
		}
	} else if !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
		return fmt.Errorf("unsupported attestation URL scheme %q", u.Scheme)
	}
	return nil
}

// VerifyNPMAttestation fetches and cryptographically verifies the SLSA v1 provenance bundle
// from an npm dist.attestations.url endpoint.
func (v *HTTPVerifier) VerifyNPMAttestation(
	ctx context.Context,
	attestURL, pkgName, version, integrityHash, declaredRepoURL string,
) (*Result, error) {
	if err := v.validateAttestURL(attestURL); err != nil {
		return &Result{Verified: false}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, attestURL, nil)
	if err != nil {
		return &Result{Degraded: true}, nil
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Argus/1.0")

	resp, err := v.client.Do(req)
	if err != nil {
		return &Result{Degraded: true}, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return &Result{Verified: false}, fmt.Errorf("attestation endpoint returned HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return &Result{Degraded: true}, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAttestationBytes+1))
	if err != nil {
		return &Result{Degraded: true}, nil
	}
	if len(body) > maxAttestationBytes {
		return &Result{Verified: false}, fmt.Errorf("attestation response exceeds %d bytes", maxAttestationBytes)
	}

	var parsed npmAttestationsResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return &Result{Verified: false}, fmt.Errorf("parse npm attestations response: %w", err)
	}
	if len(parsed.Attestations) > maxAttestations {
		return &Result{Verified: false}, fmt.Errorf("too many attestation entries (%d > %d)", len(parsed.Attestations), maxAttestations)
	}

	for _, att := range parsed.Attestations {
		if err := ctx.Err(); err != nil {
			return &Result{Degraded: true}, nil
		}
		if att.PredicateType != slsaProvenanceV1 || len(att.Bundle) == 0 {
			continue
		}
		return VerifyBundle(v.root, att.Bundle, pkgName, version, integrityHash, declaredRepoURL)
	}
	return &Result{Verified: false}, fmt.Errorf("no %s attestation bundle found", slsaProvenanceV1)
}

type sigstoreBundle struct {
	VerificationMaterial struct {
		Certificate *struct {
			RawBytes string `json:"rawBytes"`
		} `json:"certificate"`
		X509CertificateChain *struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"x509CertificateChain"`
		TLogEntries []tlogEntry `json:"tlogEntries"`
	} `json:"verificationMaterial"`
	DSSEEnvelope *struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	} `json:"dsseEnvelope"`
}

type tlogEntry struct {
	LogIndex       json.RawMessage `json:"logIndex"`
	IntegratedTime json.RawMessage `json:"integratedTime"`
	LogID          struct {
		KeyID string `json:"keyId"`
	} `json:"logId"`
	CanonicalizedBody string `json:"canonicalizedBody"`
	InclusionPromise  *struct {
		SignedEntryTimestamp string `json:"signedEntryTimestamp"`
	} `json:"inclusionPromise"`
}

type inTotoStatement struct {
	Type          string `json:"_type"`
	PredicateType string `json:"predicateType"`
	Subject       []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	Predicate struct {
		BuildDefinition struct {
			ExternalParameters struct {
				Workflow struct {
					Repository string `json:"repository"`
				} `json:"workflow"`
			} `json:"externalParameters"`
		} `json:"buildDefinition"`
	} `json:"predicate"`
}

// VerifyBundle cryptographically verifies a Sigstore v0.2/v0.3 DSSE bundle containing an
// in-toto SLSA v1 provenance statement against root, pkgName@version, integrityHash, and
// optionally checks full canonical repository-path binding against declaredRepoURL.
//
// Note: Rekor v2 tile-based inclusionProof-only entries (without legacy inclusionPromise SET)
// currently fail closed pending a dedicated tile/checkpoint verifier follow-up.
func VerifyBundle(
	root *TrustedRoot,
	bundleJSON []byte,
	pkgName, version, integrityHash, declaredRepoURL string,
) (*Result, error) {
	if root == nil || len(root.CAs) == 0 || len(root.RekorKeys) == 0 {
		return &Result{Verified: false}, fmt.Errorf("sigstore trusted root is required")
	}

	var b sigstoreBundle
	if err := json.Unmarshal(bundleJSON, &b); err != nil {
		return &Result{Verified: false}, fmt.Errorf("parse sigstore bundle: %w", err)
	}

	// 1. Leaf certificate extraction (v0.3 certificate.rawBytes or v0.2 x509CertificateChain.certificates[0].rawBytes).
	var leafB64 string
	if b.VerificationMaterial.Certificate != nil && b.VerificationMaterial.Certificate.RawBytes != "" {
		leafB64 = b.VerificationMaterial.Certificate.RawBytes
	} else if b.VerificationMaterial.X509CertificateChain != nil && len(b.VerificationMaterial.X509CertificateChain.Certificates) > 0 {
		leafB64 = b.VerificationMaterial.X509CertificateChain.Certificates[0].RawBytes
	} else {
		return &Result{Verified: false}, fmt.Errorf("sigstore bundle missing Fulcio leaf certificate")
	}
	leafDER, err := decodeStrictBase64(leafB64)
	if err != nil {
		return &Result{Verified: false}, fmt.Errorf("decode Fulcio leaf certificate: %w", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return &Result{Verified: false}, fmt.Errorf("parse Fulcio leaf certificate: %w", err)
	}

	// 2. DSSE envelope verification (bounded signature count).
	if b.DSSEEnvelope == nil {
		return &Result{Verified: false}, fmt.Errorf("sigstore bundle missing dsseEnvelope")
	}
	if b.DSSEEnvelope.PayloadType != inTotoPayloadType {
		return &Result{Verified: false}, fmt.Errorf("unexpected DSSE payloadType %q", b.DSSEEnvelope.PayloadType)
	}
	payloadBytes, err := decodeStrictBase64(b.DSSEEnvelope.Payload)
	if err != nil {
		return &Result{Verified: false}, fmt.Errorf("decode DSSE payload: %w", err)
	}
	if len(b.DSSEEnvelope.Signatures) == 0 {
		return &Result{Verified: false}, fmt.Errorf("DSSE envelope contains no signatures")
	}
	if len(b.DSSEEnvelope.Signatures) > maxDSSESignatures {
		return &Result{Verified: false}, fmt.Errorf("too many DSSE signatures (%d > %d)", len(b.DSSEEnvelope.Signatures), maxDSSESignatures)
	}

	pae := buildDSSEPAE(b.DSSEEnvelope.PayloadType, payloadBytes)
	verifiedSigB64 := ""
	for _, s := range b.DSSEEnvelope.Signatures {
		sigBytes, decErr := decodeStrictBase64(s.Sig)
		if decErr != nil {
			continue
		}
		if verifySignature(leafCert.PublicKey, pae, sigBytes) == nil {
			verifiedSigB64 = s.Sig
			break
		}
	}
	if verifiedSigB64 == "" {
		return &Result{Verified: false}, fmt.Errorf("DSSE signature verification failed")
	}

	// 3. Rekor transparency log verification (bounded entry count, SET + canonicalizedBody binding + validFor).
	if len(b.VerificationMaterial.TLogEntries) > maxTLogEntries {
		return &Result{Verified: false}, fmt.Errorf("too many tlog entries (%d > %d)", len(b.VerificationMaterial.TLogEntries), maxTLogEntries)
	}
	payloadHash := sha256.Sum256(payloadBytes)
	payloadSHA256Hex := hex.EncodeToString(payloadHash[:])
	var integratedTime time.Time
	var lastTlogErr error
	tlogVerified := false
	for _, entry := range b.VerificationMaterial.TLogEntries {
		rekorEntry, ok := root.RekorKeys[entry.LogID.KeyID]
		if !ok {
			lastTlogErr = fmt.Errorf("unknown Rekor logId %q", entry.LogID.KeyID)
			continue
		}
		ts, vErr := verifyTLogEntry(entry, rekorEntry, payloadSHA256Hex, verifiedSigB64, leafCert.Raw)
		if vErr != nil {
			lastTlogErr = vErr
			continue
		}
		// 4. Fulcio X.509 chain verification against a CA whose validFor window covers integratedTime.
		if !verifyFulcioChainAt(leafCert, root.CAs, ts) {
			lastTlogErr = fmt.Errorf("Fulcio certificate chain invalid or outside CA validFor window at integratedTime")
			continue
		}
		integratedTime = ts
		tlogVerified = true
		break
	}
	if !tlogVerified || integratedTime.IsZero() {
		if lastTlogErr == nil {
			lastTlogErr = fmt.Errorf("sigstore bundle contains no tlogEntries")
		}
		return &Result{Verified: false}, lastTlogErr
	}

	// 5. in-toto SLSA v1 statement binding to pkgName@version and integrityHash (sha512).
	var stmt inTotoStatement
	if err := json.Unmarshal(payloadBytes, &stmt); err != nil {
		return &Result{Verified: false}, fmt.Errorf("parse in-toto statement: %w", err)
	}
	if stmt.Type != inTotoStatementV1 && stmt.Type != inTotoStatementV01 {
		return &Result{Verified: false}, fmt.Errorf("unexpected in-toto statement _type %q", stmt.Type)
	}
	if stmt.PredicateType != slsaProvenanceV1 {
		return &Result{Verified: false}, fmt.Errorf("unexpected in-toto predicateType %q", stmt.PredicateType)
	}
	if len(stmt.Subject) > maxSubjects {
		return &Result{Verified: false}, fmt.Errorf("too many in-toto subjects (%d > %d)", len(stmt.Subject), maxSubjects)
	}
	expectedSHA512Hex, err := parseNPMIntegritySHA512Hex(integrityHash)
	if err != nil {
		return &Result{Verified: false}, err
	}
	subjectMatched := false
	for _, subj := range stmt.Subject {
		actual := strings.ToLower(subj.Digest["sha512"])
		if len(actual) != 128 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(actual), []byte(expectedSHA512Hex)) == 1 && matchNPMPurl(subj.Name, pkgName, version) {
			subjectMatched = true
			break
		}
	}
	if !subjectMatched {
		return &Result{Verified: false}, fmt.Errorf("in-toto subject does not match %s@%s and integrity hash", pkgName, version)
	}

	// 6. Fulcio OID 1.3.6.1.4.1.57264.1.12 Source Repository URI + OIDC issuer + SAN URI cross-check.
	oidRepoURI, err := extractFulcioStringExt(leafCert, oidSourceRepositoryURI)
	if err != nil {
		return &Result{Verified: false}, fmt.Errorf("Fulcio Source Repository URI (1.3.6.1.4.1.57264.1.12): %w", err)
	}
	oidHost, oidPath, err := canonicalizeExactHTTPSRepo(oidRepoURI)
	if err != nil {
		return &Result{Verified: false}, fmt.Errorf("invalid Fulcio source repository URI %q: %w", oidRepoURI, err)
	}
	if err := verifyFulcioIssuerAndSAN(leafCert, oidHost, oidPath); err != nil {
		return &Result{Verified: false}, err
	}

	if wfRepo := strings.TrimSpace(stmt.Predicate.BuildDefinition.ExternalParameters.Workflow.Repository); wfRepo != "" {
		wfHost, wfPath, wfErr := canonicalizeExactHTTPSRepo(wfRepo)
		if wfErr != nil || !sameCanonicalRepo(oidHost, oidPath, wfHost, wfPath) {
			return &Result{Verified: false}, fmt.Errorf("SLSA workflow repository %q does not match Fulcio OID repository %q", wfRepo, oidRepoURI)
		}
	}

	repoBound := false
	if strings.TrimSpace(declaredRepoURL) != "" {
		dHost, dPath, dErr := canonicalizeDeclaredRepo(declaredRepoURL)
		if dErr == nil && sameCanonicalRepo(oidHost, oidPath, dHost, dPath) {
			repoBound = true
		}
	}

	return &Result{
		Verified:         true,
		SourceRepository: fmt.Sprintf("https://%s/%s", oidHost, oidPath),
		RepoBound:        repoBound,
	}, nil
}

func verifyFulcioChainAt(leaf *x509.Certificate, cas []fulcioCAEntry, ts time.Time) bool {
	for _, ca := range cas {
		if !ca.ValidFor.contains(ts) {
			continue
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots:         ca.Roots,
			Intermediates: ca.Intermediates,
			CurrentTime:   ts,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		}); err == nil {
			return true
		}
	}
	return false
}

func verifyFulcioIssuerAndSAN(cert *x509.Certificate, oidHost, oidPath string) error {
	issuer, err := extractFulcioStringExt(cert, oidOIDCIssuerV2)
	if err != nil {
		issuer, err = extractFulcioStringExt(cert, oidOIDCIssuerV1)
		if err != nil {
			return fmt.Errorf("Fulcio certificate missing OIDC issuer extension (1.3.6.1.4.1.57264.1.8/.1.1)")
		}
	}
	issuer = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(issuer)), "/")
	if !strings.HasPrefix(issuer, "https://") {
		return fmt.Errorf("Fulcio OIDC issuer %q must use https://", issuer)
	}

	var expectedIssuer string
	switch oidHost {
	case "github.com":
		expectedIssuer = githubOIDCIssuer
	case "gitlab.com":
		expectedIssuer = gitlabOIDCIssuer
	}
	if expectedIssuer != "" {
		if issuer != expectedIssuer {
			return fmt.Errorf("Fulcio OIDC issuer %q does not match expected issuer %q for %s", issuer, expectedIssuer, oidHost)
		}
		wantPrefix := "https://" + oidHost + "/" + strings.ToLower(oidPath) + "/"
		matchedSAN := false
		for _, san := range cert.URIs {
			if san == nil || !strings.EqualFold(san.Scheme, "https") {
				continue
			}
			sanNorm := "https://" + strings.ToLower(san.Hostname()) + strings.ToLower(san.Path)
			if (san.Port() == "" || san.Port() == "443") && strings.HasPrefix(sanNorm, wantPrefix) {
				matchedSAN = true
				break
			}
		}
		if !matchedSAN {
			return fmt.Errorf("Fulcio certificate SAN URI does not match repository %s/%s", oidHost, oidPath)
		}
	}
	return nil
}

func sameCanonicalRepo(hostA, pathA, hostB, pathB string) bool {
	return strings.EqualFold(hostA, hostB) && strings.EqualFold(pathA, pathB)
}

// canonicalizeExactHTTPSRepo requires an explicit https:// URL and preserves all path segments
// (preventing GitLab nested subgroup truncation collisions).
func canonicalizeExactHTTPSRepo(raw string) (host, repoPath string, err error) {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(s), "https://") {
		return "", "", fmt.Errorf("repository URL must use explicit https:// scheme")
	}
	return parseCanonicalHTTPSRepo(s)
}

// canonicalizeDeclaredRepo normalizes npm repository.url forms (git+https://, ssh://, git://,
// git@host:path, .git suffix) while preserving all path segments and rejecting HTTP or non-443 ports.
func canonicalizeDeclaredRepo(raw string) (host, repoPath string, err error) {
	s := strings.TrimSpace(raw)
	if strings.ContainsAny(s, "\x00\r\n \t") {
		return "", "", fmt.Errorf("invalid whitespace or control characters in repository URL")
	}
	s = strings.TrimPrefix(s, "git+")
	if strings.HasPrefix(strings.ToLower(s), "http://") {
		return "", "", fmt.Errorf("insecure http:// repository URL rejected")
	}
	s = strings.TrimPrefix(s, "git://")
	s = strings.TrimPrefix(s, "ssh://")
	if strings.HasPrefix(s, "git@") {
		s = strings.TrimPrefix(s, "git@")
		s = strings.Replace(s, ":", "/", 1)
		s = "https://" + s
	} else if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	if !strings.HasPrefix(strings.ToLower(s), "https://") {
		return "", "", fmt.Errorf("unsupported repository URL scheme")
	}
	return parseCanonicalHTTPSRepo(s)
}

func parseCanonicalHTTPSRepo(s string) (host, repoPath string, err error) {
	if strings.ContainsAny(s, "\x00\r\n \t") {
		return "", "", fmt.Errorf("invalid whitespace or control characters in repository URL")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", err
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("userinfo, query, or fragment forbidden in repository URL")
	}
	if p := u.Port(); p != "" && p != "443" {
		return "", "", fmt.Errorf("non-standard port %q forbidden in repository URL", p)
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return "", "", fmt.Errorf("missing hostname in repository URL")
	}
	cleanPath := strings.Trim(u.Path, "/")
	cleanPath = strings.TrimSuffix(cleanPath, ".git")
	cleanPath = strings.Trim(cleanPath, "/")
	parts := strings.Split(cleanPath, "/")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("repository path must contain at least owner and repo")
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || len(seg) > 128 || !safeRepoSegRe.MatchString(seg) {
			return "", "", fmt.Errorf("invalid repository path segment %q", seg)
		}
	}
	return hostname, strings.Join(parts, "/"), nil
}

func verifyTLogEntry(entry tlogEntry, rekorEntry rekorKeyEntry, payloadSHA256Hex, verifiedSigB64 string, leafCertRaw []byte) (time.Time, error) {
	if entry.InclusionPromise == nil || entry.InclusionPromise.SignedEntryTimestamp == "" {
		return time.Time{}, fmt.Errorf("Rekor tlogEntry missing inclusionPromise.signedEntryTimestamp")
	}
	if !isStrictBase64Alphabet(entry.CanonicalizedBody) || entry.CanonicalizedBody == "" {
		return time.Time{}, fmt.Errorf("Rekor tlogEntry has invalid canonicalizedBody encoding")
	}
	keyIDBytes, err := decodeStrictBase64(entry.LogID.KeyID)
	if err != nil || len(keyIDBytes) == 0 {
		return time.Time{}, fmt.Errorf("Rekor tlogEntry has invalid logId.keyId")
	}
	integratedUnix, err := parseJSONInt64(entry.IntegratedTime)
	if err != nil || integratedUnix <= 0 {
		return time.Time{}, fmt.Errorf("Rekor tlogEntry has invalid integratedTime")
	}
	ts := time.Unix(integratedUnix, 0).UTC()
	if !rekorEntry.ValidFor.contains(ts) {
		return time.Time{}, fmt.Errorf("Rekor tlogEntry integratedTime outside log key validFor window")
	}
	logIndex, err := parseJSONInt64(entry.LogIndex)
	if err != nil || logIndex < 0 {
		return time.Time{}, fmt.Errorf("Rekor tlogEntry has invalid logIndex")
	}

	// Verify canonicalizedBody binds to this exact DSSE payload hash, signature, and Fulcio leaf certificate.
	cbBytes, err := decodeStrictBase64(entry.CanonicalizedBody)
	if err != nil {
		return time.Time{}, fmt.Errorf("decode Rekor canonicalizedBody: %w", err)
	}
	if err := verifyRekorBodyBinding(cbBytes, payloadSHA256Hex, verifiedSigB64, leafCertRaw); err != nil {
		return time.Time{}, err
	}

	// Verify RFC 8785 canonical Signed Entry Timestamp (SET).
	canonical := fmt.Sprintf(
		`{"body":%q,"integratedTime":%d,"logID":%q,"logIndex":%d}`,
		entry.CanonicalizedBody,
		integratedUnix,
		hex.EncodeToString(keyIDBytes),
		logIndex,
	)
	setBytes, err := decodeStrictBase64(entry.InclusionPromise.SignedEntryTimestamp)
	if err != nil {
		return time.Time{}, fmt.Errorf("decode Rekor signedEntryTimestamp: %w", err)
	}
	if err := verifyRekorSET(rekorEntry.Key, []byte(canonical), setBytes); err != nil {
		return time.Time{}, fmt.Errorf("Rekor SET verification failed: %w", err)
	}

	return ts, nil
}

func verifyRekorBodyBinding(cbBytes []byte, payloadSHA256Hex, verifiedSigB64 string, leafCertRaw []byte) error {
	var header struct {
		APIVersion string          `json:"apiVersion"`
		Kind       string          `json:"kind"`
		Spec       json.RawMessage `json:"spec"`
	}
	if err := json.Unmarshal(cbBytes, &header); err != nil {
		return fmt.Errorf("parse Rekor canonicalizedBody: %w", err)
	}

	switch header.Kind {
	case "dsse":
		if header.APIVersion != "0.0.1" {
			return fmt.Errorf("unsupported Rekor dsse apiVersion %q", header.APIVersion)
		}
		var spec struct {
			PayloadHash struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"value"`
			} `json:"payloadHash"`
			Signatures []struct {
				Signature string `json:"signature"`
				Verifier  string `json:"verifier"`
			} `json:"signatures"`
		}
		if err := json.Unmarshal(header.Spec, &spec); err != nil {
			return fmt.Errorf("parse Rekor dsse spec: %w", err)
		}
		if !strings.EqualFold(spec.PayloadHash.Algorithm, "sha256") ||
			subtle.ConstantTimeCompare([]byte(strings.ToLower(spec.PayloadHash.Value)), []byte(payloadSHA256Hex)) != 1 {
			return fmt.Errorf("Rekor dsse payloadHash mismatch")
		}
		for _, s := range spec.Signatures {
			if subtle.ConstantTimeCompare([]byte(s.Signature), []byte(verifiedSigB64)) != 1 {
				continue
			}
			certDER, err := decodeVerifierCertBytes(s.Verifier)
			if err == nil && bytes.Equal(certDER, leafCertRaw) {
				return nil
			}
		}
		return fmt.Errorf("Rekor dsse signature/verifier does not match DSSE envelope and leaf certificate")

	case "intoto":
		if header.APIVersion != "0.0.2" {
			return fmt.Errorf("unsupported Rekor intoto apiVersion %q", header.APIVersion)
		}
		var spec struct {
			Content struct {
				PayloadHash struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				} `json:"payloadHash"`
				Envelope struct {
					Signatures []struct {
						Sig       string `json:"sig"`
						PublicKey string `json:"publicKey"`
					} `json:"signatures"`
				} `json:"envelope"`
			} `json:"content"`
		}
		if err := json.Unmarshal(header.Spec, &spec); err != nil {
			return fmt.Errorf("parse Rekor intoto spec: %w", err)
		}
		if !strings.EqualFold(spec.Content.PayloadHash.Algorithm, "sha256") ||
			subtle.ConstantTimeCompare([]byte(strings.ToLower(spec.Content.PayloadHash.Value)), []byte(payloadSHA256Hex)) != 1 {
			return fmt.Errorf("Rekor intoto payloadHash mismatch")
		}
		for _, s := range spec.Content.Envelope.Signatures {
			if subtle.ConstantTimeCompare([]byte(s.Sig), []byte(verifiedSigB64)) != 1 {
				continue
			}
			certDER, err := decodeVerifierCertBytes(s.PublicKey)
			if err == nil && bytes.Equal(certDER, leafCertRaw) {
				return nil
			}
		}
		return fmt.Errorf("Rekor intoto signature/publicKey does not match DSSE envelope and leaf certificate")

	default:
		return fmt.Errorf("unsupported Rekor entry kind %q", header.Kind)
	}
}

func decodeVerifierCertBytes(b64 string) ([]byte, error) {
	raw, err := decodeStrictBase64(b64)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN ")) {
		block, _ := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("invalid PEM certificate in Rekor verifier")
		}
		return block.Bytes, nil
	}
	return raw, nil
}

func buildDSSEPAE(payloadType string, payload []byte) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	buf.Write(payload)
	return buf.Bytes()
}

func verifySignature(pub crypto.PublicKey, message, sig []byte) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		var digest []byte
		switch k.Curve {
		case elliptic.P256():
			h := sha256.Sum256(message)
			digest = h[:]
		case elliptic.P384():
			h := sha512.Sum384(message)
			digest = h[:]
		case elliptic.P521():
			h := sha512.Sum512(message)
			digest = h[:]
		default:
			return fmt.Errorf("unsupported ECDSA curve")
		}
		if !ecdsa.VerifyASN1(k, digest, sig) {
			return fmt.Errorf("ECDSA signature invalid")
		}
		return nil
	case ed25519.PublicKey:
		if !ed25519.Verify(k, message, sig) {
			return fmt.Errorf("Ed25519 signature invalid")
		}
		return nil
	case *rsa.PublicKey:
		h := sha256.Sum256(message)
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig)
	default:
		return fmt.Errorf("unsupported public key type %T", pub)
	}
}

func verifyRekorSET(pub crypto.PublicKey, canonical, sig []byte) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return fmt.Errorf("unsupported Rekor ECDSA curve")
		}
		h := sha256.Sum256(canonical)
		if !ecdsa.VerifyASN1(k, h[:], sig) {
			return fmt.Errorf("Rekor ECDSA SET invalid")
		}
		return nil
	case ed25519.PublicKey:
		if !ed25519.Verify(k, canonical, sig) {
			return fmt.Errorf("Rekor Ed25519 SET invalid")
		}
		return nil
	default:
		return fmt.Errorf("unsupported Rekor key type %T", pub)
	}
}

func extractFulcioStringExt(cert *x509.Certificate, oid asn1.ObjectIdentifier) (string, error) {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oid) {
			continue
		}
		var rv asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &rv)
		if err != nil || len(rest) != 0 {
			return "", fmt.Errorf("invalid ASN.1 in Fulcio extension %v", oid)
		}
		if rv.Class != asn1.ClassUniversal || rv.IsCompound || (rv.Tag != asn1.TagUTF8String && rv.Tag != asn1.TagIA5String) {
			return "", fmt.Errorf("unexpected ASN.1 class/tag (%d/%d) in Fulcio extension %v", rv.Class, rv.Tag, oid)
		}
		s := strings.TrimSpace(string(rv.Bytes))
		if s == "" {
			return "", fmt.Errorf("empty Fulcio extension %v", oid)
		}
		return s, nil
	}
	return "", fmt.Errorf("Fulcio certificate missing extension %v", oid)
}

func parseNPMIntegritySHA512Hex(integrityHash string) (string, error) {
	const prefix = "sha512-"
	if !strings.HasPrefix(integrityHash, prefix) {
		return "", fmt.Errorf("npm integrity hash must use sha512-")
	}
	raw, err := decodeStrictBase64(strings.TrimPrefix(integrityHash, prefix))
	if err != nil || len(raw) != sha512.Size {
		return "", fmt.Errorf("invalid sha512 integrity hash")
	}
	return hex.EncodeToString(raw), nil
}

func matchNPMPurl(subjectName, pkgName, version string) bool {
	const prefix = "pkg:npm/"
	if !strings.HasPrefix(subjectName, prefix) || pkgName == "" || version == "" {
		return false
	}
	rest := strings.TrimPrefix(subjectName, prefix)
	if idx := strings.IndexAny(rest, "?#"); idx >= 0 {
		rest = rest[:idx]
	}
	atIdx := strings.LastIndexByte(rest, '@')
	if atIdx <= 0 || atIdx+1 >= len(rest) {
		return false
	}
	rawPkg := rest[:atIdx]
	rawVer := rest[atIdx+1:]
	decodedPkg, err := url.PathUnescape(rawPkg)
	if err != nil {
		return false
	}
	decodedVer, err := url.PathUnescape(rawVer)
	if err != nil {
		return false
	}
	return decodedPkg == pkgName && decodedVer == version
}

func isStrictBase64Alphabet(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
			continue
		}
		return false
	}
	return true
}

func decodeStrictBase64(s string) ([]byte, error) {
	if !isStrictBase64Alphabet(s) {
		return nil, fmt.Errorf("invalid base64 character")
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}

func parseJSONInt64(raw json.RawMessage) (int64, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, fmt.Errorf("empty integer")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return 0, err
		}
		if strings.TrimSpace(s) != s || s == "" {
			return 0, fmt.Errorf("invalid integer string")
		}
		return strconv.ParseInt(s, 10, 64)
	}
	return strconv.ParseInt(string(trimmed), 10, 64)
}
