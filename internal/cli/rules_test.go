package cli

import (
	"bytes"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"bonjoski/argus/pkg/quarry"
	"bonjoski/argus/pkg/ux"
)

func TestRulesCLI_PackVerifyUpdateStatus(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubPEM, err := quarry.EncodeMLDSA87PublicKeyPEM(priv.PublicKey())
	if err != nil {
		t.Fatalf("EncodeMLDSA87PublicKeyPEM: %v", err)
	}
	privPEM, err := quarry.EncodeMLDSA87PrivateKeyPEM(priv)
	if err != nil {
		t.Fatalf("EncodeMLDSA87PrivateKeyPEM: %v", err)
	}

	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatalf("mkdir state: %v", err)
	}
	pubPath := filepath.Join(tmp, "pub.pem")
	privPath := filepath.Join(tmp, "priv.pem")
	if err := os.WriteFile(pubPath, pubPEM, 0o600); err != nil {
		t.Fatalf("write pub: %v", err)
	}
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		t.Fatalf("write priv: %v", err)
	}

	rulesDir := filepath.Join(tmp, "rules")
	if err := os.MkdirAll(rulesDir, 0o700); err != nil {
		t.Fatalf("mkdir rules: %v", err)
	}
	ruleYAML := `name: cli_detached_rule
version: 1.0
description: "CLI rule-pack test"
severity: HIGH
window: 60s
action: kill
causal_sequence:
  - step: pkg
    events:
      - layer: supply_chain
        action: package_install
        package_name_matches: "^cli-bad-pkg$"
        vulnerable_versions: "<1.0.0"
`
	if err := os.WriteFile(filepath.Join(rulesDir, "cli_detached_rule.yaml"), []byte(ruleYAML), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	outTar := filepath.Join(tmp, "argus-rules-2026.12.28.1.tar.gz")

	origState := stateDirFlag
	origJSON := jsonOutput
	t.Cleanup(func() {
		stateDirFlag = origState
		jsonOutput = origJSON
	})
	stateDirFlag = stateDir
	jsonOutput = true

	// 1. Pack signed archive.
	var buf bytes.Buffer
	packCmd := newRulesPackCmd()
	packCmd.SetOut(&buf)
	packCmd.SetArgs([]string{"--dir", rulesDir, "--pack-version", "2026.12.28.1", "--out", outTar, "--sign-key", privPath})
	if err := packCmd.Execute(); err != nil {
		t.Fatalf("rules pack failed: %v", err)
	}

	// 2. Update fails closed without trusted key and returns FixForwardError.
	updateNoKey := newRulesUpdateCmd()
	updateNoKey.SetArgs([]string{"--from", outTar})
	err = updateNoKey.Execute()
	var ff *ux.FixForwardError
	if !errors.As(err, &ff) || ff.ExitCode != 10 {
		t.Fatalf("expected FixForwardError(exit=10) without --key, got: %v", err)
	}

	// 2b. Dangling symlink at trusted_pubkeys.pem must fail closed rather than silently returning nil.
	rulesBase := filepath.Join(stateDir, "rules")
	_ = os.MkdirAll(rulesBase, 0o700)
	dangling := filepath.Join(rulesBase, "trusted_pubkeys.pem")
	_ = os.Symlink(filepath.Join(tmp, "nonexistent.pem"), dangling)
	if _, symErr := resolveTrustedRulePackKeys(""); symErr == nil {
		t.Fatal("expected symlinked trusted_pubkeys.pem to fail closed")
	}
	_ = os.Remove(dangling)

	// 2c. Pack with --write-pubkey emits matching public key.
	emittedPub := filepath.Join(tmp, "emitted_pub.pem")
	buf.Reset()
	packPubCmd := newRulesPackCmd()
	packPubCmd.SetOut(&buf)
	packPubCmd.SetArgs([]string{"--dir", rulesDir, "--pack-version", "2026.12.28.1", "--out", outTar, "--sign-key", privPath, "--write-pubkey", emittedPub})
	if err := packPubCmd.Execute(); err != nil {
		t.Fatalf("rules pack --write-pubkey failed: %v", err)
	}
	if _, err := os.Stat(emittedPub); err != nil {
		t.Fatalf("expected emitted pubkey file: %v", err)
	}

	// 3. Update succeeds with pinned public key.
	buf.Reset()
	updateCmd := newRulesUpdateCmd()
	updateCmd.SetOut(&buf)
	updateCmd.SetArgs([]string{"--from", outTar, "--key", pubPath})
	if err := updateCmd.Execute(); err != nil {
		t.Fatalf("rules update failed: %v", err)
	}

	// 4. Verify succeeds against active pack.
	buf.Reset()
	verifyCmd := newRulesVerifyCmd()
	verifyCmd.SetOut(&buf)
	verifyCmd.SetArgs([]string{"--key", pubPath})
	if err := verifyCmd.Execute(); err != nil {
		t.Fatalf("rules verify failed: %v", err)
	}

	// 5. Status reports detached pack.
	buf.Reset()
	statusCmd := newRulesStatusCmd()
	statusCmd.SetOut(&buf)
	statusCmd.SetArgs([]string{"--key", pubPath})
	if err := statusCmd.Execute(); err != nil {
		t.Fatalf("rules status failed: %v", err)
	}
	var st quarry.RulePackStatus
	if err := json.Unmarshal(buf.Bytes(), &st); err != nil {
		t.Fatalf("decode status json: %v (raw=%s)", err, buf.String())
	}
	if st.Source != quarry.RulePackSourceDetached || st.PackVersion != "2026.12.28.1" {
		t.Fatalf("unexpected rules status: %+v", st)
	}
}
