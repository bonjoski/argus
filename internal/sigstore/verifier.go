package sigstore

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bonjoski/argus/internal/vcs"
)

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
	DSSEEnvelope *dsseEnvelope `json:"dsseEnvelope"`
}

type dsseEnvelope struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
	Signatures  []struct {
		Sig string `json:"sig"`
	} `json:"signatures"`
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

	leafCert, err := extractFulcioLeafCert(&b)
	if err != nil {
		return &Result{Verified: false}, err
	}

	payloadBytes, verifiedSigB64, err := verifyDSSEEnvelope(b.DSSEEnvelope, leafCert)
	if err != nil {
		return &Result{Verified: false}, err
	}

	if tErr := verifyBundleTLogAndChain(root, b.VerificationMaterial.TLogEntries, payloadBytes, verifiedSigB64, leafCert); tErr != nil {
		return &Result{Verified: false}, tErr
	}

	stmt, err := verifyInTotoStatement(payloadBytes, pkgName, version, integrityHash)
	if err != nil {
		return &Result{Verified: false}, err
	}

	return verifyFulcioIdentityAndRepo(leafCert, stmt, declaredRepoURL)
}

func extractFulcioLeafCert(b *sigstoreBundle) (*x509.Certificate, error) {
	var leafB64 string
	if b.VerificationMaterial.Certificate != nil && b.VerificationMaterial.Certificate.RawBytes != "" {
		leafB64 = b.VerificationMaterial.Certificate.RawBytes
	} else if b.VerificationMaterial.X509CertificateChain != nil && len(b.VerificationMaterial.X509CertificateChain.Certificates) > 0 {
		leafB64 = b.VerificationMaterial.X509CertificateChain.Certificates[0].RawBytes
	} else {
		return nil, fmt.Errorf("sigstore bundle missing Fulcio leaf certificate")
	}
	leafDER, err := decodeStrictBase64(leafB64)
	if err != nil {
		return nil, fmt.Errorf("decode Fulcio leaf certificate: %w", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, fmt.Errorf("parse Fulcio leaf certificate: %w", err)
	}
	return leafCert, nil
}

func verifyDSSEEnvelope(env *dsseEnvelope, leafCert *x509.Certificate) ([]byte, string, error) {
	if env == nil {
		return nil, "", fmt.Errorf("sigstore bundle missing dsseEnvelope")
	}
	if env.PayloadType != inTotoPayloadType {
		return nil, "", fmt.Errorf("unexpected DSSE payloadType %q", env.PayloadType)
	}
	payloadBytes, err := decodeStrictBase64(env.Payload)
	if err != nil {
		return nil, "", fmt.Errorf("decode DSSE payload: %w", err)
	}
	if len(env.Signatures) == 0 {
		return nil, "", fmt.Errorf("DSSE envelope contains no signatures")
	}
	if len(env.Signatures) > maxDSSESignatures {
		return nil, "", fmt.Errorf("too many DSSE signatures (%d > %d)", len(env.Signatures), maxDSSESignatures)
	}

	pae := buildDSSEPAE(env.PayloadType, payloadBytes)
	for _, s := range env.Signatures {
		sigBytes, decErr := decodeStrictBase64(s.Sig)
		if decErr != nil {
			continue
		}
		if verifySignature(leafCert.PublicKey, pae, sigBytes) == nil {
			return payloadBytes, s.Sig, nil
		}
	}
	return nil, "", fmt.Errorf("DSSE signature verification failed")
}

func verifyBundleTLogAndChain(root *TrustedRoot, entries []tlogEntry, payloadBytes []byte, verifiedSigB64 string, leafCert *x509.Certificate) error {
	if len(entries) > maxTLogEntries {
		return fmt.Errorf("too many tlog entries (%d > %d)", len(entries), maxTLogEntries)
	}
	payloadHash := sha256.Sum256(payloadBytes)
	payloadSHA256Hex := hex.EncodeToString(payloadHash[:])
	var lastTlogErr error
	for _, entry := range entries {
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
		if !verifyFulcioChainAt(leafCert, root.CAs, ts) {
			lastTlogErr = fmt.Errorf("Fulcio certificate chain invalid or outside CA validFor window at integratedTime")
			continue
		}
		if !ts.IsZero() {
			return nil
		}
	}
	if lastTlogErr == nil {
		lastTlogErr = fmt.Errorf("sigstore bundle contains no tlogEntries")
	}
	return lastTlogErr
}

func verifyInTotoStatement(payloadBytes []byte, pkgName, version, integrityHash string) (*inTotoStatement, error) {
	var stmt inTotoStatement
	if err := json.Unmarshal(payloadBytes, &stmt); err != nil {
		return nil, fmt.Errorf("parse in-toto statement: %w", err)
	}
	if stmt.Type != inTotoStatementV1 && stmt.Type != inTotoStatementV01 {
		return nil, fmt.Errorf("unexpected in-toto statement _type %q", stmt.Type)
	}
	if stmt.PredicateType != slsaProvenanceV1 {
		return nil, fmt.Errorf("unexpected in-toto predicateType %q", stmt.PredicateType)
	}
	if len(stmt.Subject) > maxSubjects {
		return nil, fmt.Errorf("too many in-toto subjects (%d > %d)", len(stmt.Subject), maxSubjects)
	}
	expectedSHA512Hex, err := parseNPMIntegritySHA512Hex(integrityHash)
	if err != nil {
		return nil, err
	}
	for _, subj := range stmt.Subject {
		actual := strings.ToLower(subj.Digest["sha512"])
		if len(actual) != 128 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(actual), []byte(expectedSHA512Hex)) == 1 && matchNPMPurl(subj.Name, pkgName, version) {
			return &stmt, nil
		}
	}
	return nil, fmt.Errorf("in-toto subject does not match %s@%s and integrity hash", pkgName, version)
}

func verifyFulcioIdentityAndRepo(leafCert *x509.Certificate, stmt *inTotoStatement, declaredRepoURL string) (*Result, error) {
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
