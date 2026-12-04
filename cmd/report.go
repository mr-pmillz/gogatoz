package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mr-pmillz/gogatoz/pkg/analyze"
	"github.com/mr-pmillz/gogatoz/pkg/enumerate"
	"github.com/mr-pmillz/gogatoz/pkg/enumerate/report"
	"github.com/mr-pmillz/gogatoz/pkg/store"
	"github.com/spf13/cobra"
)

var (
	reportInput        string
	reportDBPath       string
	reportSessionID    uint
	reportFormat       string
	reportOutputPath   string
	reportOnlyFindings bool
	reportFilterFP     bool
)

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Generate an HTML report from previous scan results",
	Long: `Reads enumerate results from a JSONL file or SQLite database and generates
a self-contained HTML report with charts and searchable tables.

Examples:
  # From JSONL file (default: HTML output)
  gogatoz report --input results.jsonl --output report.html

  # From SQLite database
  gogatoz report --db results.sqlite3 --session 1 --output report.html

  # Text format
  gogatoz report --input results.jsonl --format text`,
	RunE: func(cmd *cobra.Command, args []string) error {
		var results []enumerate.Result
		var attacks []report.AttackView
		var err error

		switch {
		case strings.TrimSpace(reportDBPath) != "":
			results, attacks, err = loadFromDB(reportDBPath, reportSessionID)
		case strings.TrimSpace(reportInput) != "":
			results, err = loadFromFile(reportInput)
		default:
			// Fall back to default DB path if it exists
			defDB := defaultDBPath()
			if defDB != "" {
				if _, statErr := os.Stat(defDB); statErr == nil {
					results, attacks, err = loadFromDB(defDB, reportSessionID)
					break
				}
			}
			return fmt.Errorf("either --input or --db is required (no default database found at %s)", defDB)
		}
		if err != nil {
			return err
		}

		// Determine output destination
		w := cmd.OutOrStdout()
		if p := strings.TrimSpace(reportOutputPath); p != "" {
			f, fErr := os.Create(p)
			if fErr != nil {
				return fmt.Errorf("create output file: %w", fErr)
			}
			defer f.Close()
			w = f
		}

		// Apply false positive filtering if requested
		if reportFilterFP {
			rules := analyze.DefaultFPRules()
			for i := range results {
				results[i].Findings = analyze.ApplyFPRules(results[i].Findings, rules)
			}
		}

		repOpts := report.Options{OnlyFindings: reportOnlyFindings, FilterFalsePositives: reportFilterFP}
		rep := report.Build(results, repOpts)
		if len(attacks) > 0 {
			rep.AddAttacks(attacks)
		}
		fmtSel := strings.ToLower(strings.TrimSpace(reportFormat))

		switch fmtSel {
		case fmtJSON:
			return report.RenderJSON(w, rep, true)
		case fmtJSONL:
			return report.RenderJSONL(w, results, repOpts)
		case fmtSARIF:
			return WriteSARIF(w, collectReportFindings(results), version)
		case fmtGLSAST:
			return WriteGLSAST(w, collectReportFindings(results), version, rep.GeneratedAt, time.Now())
		case fmtCSV:
			return report.RenderCSV(w, results)
		case "text":
			return report.RenderPTerm(w, rep)
		default: // html is the default for this command
			return report.RenderHTML(w, rep, version)
		}
	},
}

func loadFromDB(dbPath string, sessionID uint) ([]enumerate.Result, []report.AttackView, error) {
	if sessionID == 0 {
		return nil, nil, fmt.Errorf("--session is required when using --db")
	}
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, nil, fmt.Errorf("open database: %w", err)
	}
	defer st.Close()

	sess, err := st.GetSession(sessionID)
	if err != nil {
		return nil, nil, fmt.Errorf("load session %d: %w", sessionID, err)
	}
	return storeToResults(sess.EnumerateResults), storeToAttackViews(sess.AttackResults), nil
}

func storeToResults(ers []store.EnumerateResult) []enumerate.Result {
	results := make([]enumerate.Result, len(ers))
	for i, er := range ers {
		results[i] = enumerate.Result{
			ProjectID:         er.GitLabProjectID,
			ProjectPathWithNS: er.PathWithNamespace,
			WebURL:            er.WebURL,
			DefaultBranch:     er.DefaultBranch,
			StarCount:         er.StarCount,
			HasCIPipeline:     er.HasCIPipeline,
			RunnersTotal:      er.RunnersTotal,
			RunnersOnline:     er.RunnersOnline,
			DurationMS:        er.DurationMS,
			Error:             er.Error,
		}
		for _, sf := range er.Findings {
			results[i].Findings = append(results[i].Findings, analyze.Finding{
				ID:                  sf.FindingID,
				Severity:            analyze.Severity(sf.Severity),
				Title:               sf.Title,
				Description:         sf.Description,
				Evidence:            sf.Evidence,
				JobName:             sf.JobName,
				Recommendation:      sf.Recommendation,
				FalsePositive:       sf.FalsePositive,
				FalsePositiveReason: sf.FalsePositiveReason,
			})
		}
	}
	return results
}

func storeToAttackViews(ars []store.AttackResult) []report.AttackView {
	views := make([]report.AttackView, len(ars))
	for i, ar := range ars {
		views[i] = report.AttackView{
			PathWithNamespace: ar.PathWithNamespace,
			WebURL:            ar.WebURL,
			Mode:              ar.Mode,
			Payload:           ar.Payload,
			Branch:            ar.Branch,
			PipelineURL:       ar.PipelineURL,
			PipelineID:        ar.PipelineID,
			Tags:              ar.Tags,
			Status:            ar.Status,
			Error:             ar.Error,
			DurationMS:        ar.DurationMS,
		}
	}
	return views
}

func loadFromFile(path string) ([]enumerate.Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open input: %w", err)
	}
	defer f.Close()

	reader := newBoundedInput(f)
	isArray, err := detectEnumerateJSONArray(reader)
	if err != nil {
		return nil, fmt.Errorf("read input: %w", err)
	}
	if isArray {
		return decodeEnumerateJSONArray(reader)
	}
	return readEnumerateJSONL(reader)
}

// readEnumerateJSONL loads bounded native records from the canonical input
// reader, allowing blank lines without counting them toward the record maximum.
func readEnumerateJSONL(reader *bufio.Reader) ([]enumerate.Result, error) {
	results := make([]enumerate.Result, 0)
	for {
		line, more, err := reader.ReadLine()
		if err == io.EOF {
			return results, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read JSONL: %w", err)
		}
		record := append([]byte(nil), line...)
		if len(record) > maxEnumerateRecordBytes {
			return nil, fmt.Errorf("enumerate JSONL record exceeds %d bytes", maxEnumerateRecordBytes)
		}
		for more {
			line, more, err = reader.ReadLine()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("read JSONL: %w", err)
			}
			if len(record)+len(line) > maxEnumerateRecordBytes {
				return nil, fmt.Errorf("enumerate JSONL record exceeds %d bytes", maxEnumerateRecordBytes)
			}
			record = append(record, line...)
		}

		line = bytes.TrimSpace(record)
		if len(line) == 0 {
			continue
		}
		if len(results) >= maxEnumerateInputRecords {
			return nil, fmt.Errorf("enumerate input exceeds %d records", maxEnumerateInputRecords)
		}
		var result enumerate.Result
		if err := json.Unmarshal(line, &result); err != nil {
			return nil, fmt.Errorf("decode JSONL line: %w", err)
		}
		results = append(results, result)
	}
}

func init() {
	rootCmd.AddCommand(reportCmd)
	reportCmd.Flags().StringVarP(&reportInput, "input", "i", "", "Path to JSONL or JSON file with enumerate results")
	reportCmd.Flags().StringVar(&reportDBPath, "db", "", "SQLite database path")
	reportCmd.Flags().UintVar(&reportSessionID, "session", 0, "Session ID to load from database (required with --db)")
	reportCmd.Flags().StringVar(&reportFormat, "format", "html", "Output format: html|text|json|jsonl|csv|sarif|glsast")
	reportCmd.Flags().StringVarP(&reportOutputPath, "output", "o", "", "Output file path (default: stdout)")
	reportCmd.Flags().BoolVar(&reportOnlyFindings, "only-findings", false, "Only include projects with findings")
	reportCmd.Flags().BoolVar(&reportFilterFP, "filter-false-positives", false, "Apply false positive detection rules and show adjusted counts")
}

func collectReportFindings(results []enumerate.Result) []analyze.Finding {
	var all []analyze.Finding
	for _, r := range results {
		all = append(all, r.Findings...)
	}
	return all
}
