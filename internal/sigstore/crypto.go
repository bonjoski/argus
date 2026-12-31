package sigstore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	githubOIDCIssuer = "https://token.actions.githubusercontent.com"
	gitlabOIDCIssuer = "https://gitlab.com"
)

var (
	oidOIDCIssuerV1        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidOIDCIssuerV2        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidSourceRepositoryURI = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	safeRepoSegRe          = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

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
			return fmt.Errorf("fulcio certificate missing OIDC issuer extension (1.3.6.1.4.1.57264.1.8/.1.1)")
		}
	}
	issuer = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(issuer)), "/")
	if !strings.HasPrefix(issuer, "https://") {
		return fmt.Errorf("fulcio OIDC issuer %q must use https://", issuer)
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
			return fmt.Errorf("fulcio OIDC issuer %q does not match expected issuer %q for %s", issuer, expectedIssuer, oidHost)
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
			return fmt.Errorf("fulcio certificate SAN URI does not match repository %s/%s", oidHost, oidPath)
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
		return time.Time{}, fmt.Errorf("rekor tlogEntry missing inclusionPromise.signedEntryTimestamp")
	}
	if !isStrictBase64Alphabet(entry.CanonicalizedBody) || entry.CanonicalizedBody == "" {
		return time.Time{}, fmt.Errorf("rekor tlogEntry has invalid canonicalizedBody encoding")
	}
	keyIDBytes, err := decodeStrictBase64(entry.LogID.KeyID)
	if err != nil || len(keyIDBytes) == 0 {
		return time.Time{}, fmt.Errorf("rekor tlogEntry has invalid logId.keyId")
	}
	integratedUnix, err := parseJSONInt64(entry.IntegratedTime)
	if err != nil || integratedUnix <= 0 {
		return time.Time{}, fmt.Errorf("rekor tlogEntry has invalid integratedTime")
	}
	ts := time.Unix(integratedUnix, 0).UTC()
	if !rekorEntry.ValidFor.contains(ts) {
		return time.Time{}, fmt.Errorf("rekor tlogEntry integratedTime outside log key validFor window")
	}
	logIndex, err := parseJSONInt64(entry.LogIndex)
	if err != nil || logIndex < 0 {
		return time.Time{}, fmt.Errorf("rekor tlogEntry has invalid logIndex")
	}

	// Verify canonicalizedBody binds to this exact DSSE payload hash, signature, and Fulcio leaf certificate.
	cbBytes, err := decodeStrictBase64(entry.CanonicalizedBody)
	if err != nil {
		return time.Time{}, fmt.Errorf("decode Rekor canonicalizedBody: %w", err)
	}
	if bErr := verifyRekorBodyBinding(cbBytes, payloadSHA256Hex, verifiedSigB64, leafCertRaw); bErr != nil {
		return time.Time{}, bErr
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
		return time.Time{}, fmt.Errorf("rekor SET verification failed: %w", err)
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
			return fmt.Errorf("rekor dsse payloadHash mismatch")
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
		return fmt.Errorf("rekor dsse signature/verifier does not match DSSE envelope and leaf certificate")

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
			return fmt.Errorf("rekor intoto payloadHash mismatch")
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
		return fmt.Errorf("rekor intoto signature/publicKey does not match DSSE envelope and leaf certificate")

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
			return fmt.Errorf("rekor ECDSA SET invalid")
		}
		return nil
	case ed25519.PublicKey:
		if !ed25519.Verify(k, canonical, sig) {
			return fmt.Errorf("rekor Ed25519 SET invalid")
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
	return "", fmt.Errorf("fulcio certificate missing extension %v", oid)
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
