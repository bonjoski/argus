package sigstore

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"fmt"
	"time"
)

//go:embed trusted_root.json
var defaultTrustedRootJSON []byte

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
			return nil, fmt.Errorf("fulcio CA validFor: %w", err)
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
			return nil, fmt.Errorf("rekor tlog validFor: %w", err)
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
			return nil, fmt.Errorf("rekor logId.keyId %q does not match SHA-256 of public key", tl.LogID.KeyID)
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
