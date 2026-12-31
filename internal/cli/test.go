package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"bonjoski/argus/internal/procident"
	"bonjoski/argus/pkg/quarry"
)

var (
	testSequenceFile string
	testRulesPath    string
	testSocketPath   string
)

func newTestCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "test",
		Short: "Testing and validation tools for Argus runtime engines and policies",
	}

	cmd.AddCommand(newSimulateAttackCmd())
	return cmd
}

func newSimulateAttackCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "simulate-attack",
		Short: "Simulate a multi-step causal attack sequence against Quarry detection engine",
		RunE:  runSimulateAttack,
	}

	cmd.Flags().StringVar(&testSequenceFile, "sequence", "", "Path to attack sequence JSON fixture")
	cmd.Flags().StringVar(&testRulesPath, "rules", "", "Path to Quarry rules YAML directory or file")
	cmd.Flags().StringVar(&testSocketPath, "socket", "", "Unix socket path for alert dispatch")

	return cmd
}

func runSimulateAttack(cmd *cobra.Command, args []string) error {
	rules, rulesPath, err := loadSimulationRules()
	if err != nil {
		return err
	}
	correlator := quarry.NewCorrelator(quarry.CorrelatorOptions{MultiTierWindow: true})
	for _, r := range rules {
		if regErr := correlator.RegisterRule(r); regErr != nil {
			return fmt.Errorf("failed to compile rule %q: %w", r.Name, regErr)
		}
	}

	sock := testSocketPath
	if sock == "" {
		sock = daemonSocketPath
	}
	correlator.SetDispatcher(quarry.NewDispatcher(sock))

	events, seqFile, err := loadSimulationEvents()
	if err != nil {
		return err
	}

	headerStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#00D26A"))
	warnStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FF8000"))
	critStyle := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("#FF0055"))

	fmt.Println(headerStyle.Render("⚡ Argus Project Quarry: Attack Sequence Simulation"))
	fmt.Printf("   Rules Loaded:    %d from %s\n", len(rules), rulesPath)
	fmt.Printf("   Sequence Events: %d from %s\n", len(events), seqFile)
	fmt.Printf("   Alert Dispatch:  %s\n\n", sock)

	startTime := time.Now()
	var allAlerts []*quarry.Alert
	for idx, ev := range events {
		stepStart := time.Now()
		alerts, err := correlator.Ingest(ev)
		if err != nil {
			return fmt.Errorf("failed to ingest event %d: %w", idx, err)
		}
		fmt.Printf("   [%d/%d] %-14s action=%-18s latency=%v\n", idx+1, len(events), fmt.Sprintf("[%s]", ev.Layer), ev.Action, time.Since(stepStart))
		for _, a := range alerts {
			allAlerts = append(allAlerts, a)
			fmt.Printf("   %s Rule=%s Action=%s TargetPID=%d Steps=%v\n", critStyle.Render("🚨 ALERT TRIGGERED:"), a.RuleName, a.Action, a.AgentPID, a.SequenceSteps)
		}
	}

	totalDuration := time.Since(startTime)
	fmt.Println()
	if len(allAlerts) > 0 {
		fmt.Println(critStyle.Render(fmt.Sprintf("✔ Simulation finished in %v. %d ALERT(S) TRIGGERED.", totalDuration, len(allAlerts))))
		fmt.Println("   Circuit breaker tripped -> Process freeze signal dispatched.")
		return nil
	}
	fmt.Println(warnStyle.Render("⚠️  Simulation finished with 0 alerts triggered (sequence did not complete a rule)."))
	return nil
}

func loadSimulationRules() ([]*quarry.Rule, string, error) {
	rulesPath := testRulesPath
	if rulesPath == "" {
		candidates := []string{"rules/quarry", "rules/quarry/agent_exfiltration_via_curl.yaml"}
		if stateDir, sErr := procident.ResolveStateDir(); sErr == nil && stateDir != "" {
			candidates = append(candidates, filepath.Join(stateDir, "rules", "quarry"))
		}
		for _, c := range candidates {
			if _, err := os.Stat(c); err == nil {
				rulesPath = c
				break
			}
		}
	}
	if rulesPath == "" {
		return nil, "", fmt.Errorf("no quarry rules found (specify --rules <path>)")
	}
	fi, err := os.Stat(rulesPath)
	if err != nil {
		return nil, "", fmt.Errorf("failed to stat rules path %s: %w", rulesPath, err)
	}
	var rules []*quarry.Rule
	if fi.IsDir() {
		rules, err = quarry.LoadRulesFromDir(rulesPath)
	} else {
		var r *quarry.Rule
		r, err = quarry.LoadRuleFromFile(rulesPath)
		if err == nil {
			rules = []*quarry.Rule{r}
		}
	}
	if err != nil || len(rules) == 0 {
		return nil, "", fmt.Errorf("failed to load quarry rules from %s: %w", rulesPath, err)
	}
	return rules, rulesPath, nil
}

func loadSimulationEvents() ([]*quarry.Event, string, error) {
	seqFile := testSequenceFile
	if seqFile == "" {
		for _, sc := range []string{"fixtures/exfiltration_sequence.json", "fixtures/exfiltration.json"} {
			if _, err := os.Stat(sc); err == nil {
				seqFile = sc
				break
			}
		}
	}
	if seqFile == "" {
		return nil, "", fmt.Errorf("no attack sequence file found (specify --sequence <path>)")
	}
	data, err := os.ReadFile(seqFile) //nolint:gosec // G304: explicit CLI --sequence fixture path
	if err != nil {
		return nil, "", fmt.Errorf("failed to read sequence file %s: %w", seqFile, err)
	}
	var events []*quarry.Event
	if err := json.Unmarshal(data, &events); err != nil {
		return nil, "", fmt.Errorf("failed to parse sequence events JSON: %w", err)
	}
	return events, seqFile, nil
}
