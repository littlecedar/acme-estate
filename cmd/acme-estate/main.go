package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"

	"github.com/littlecedar/acme-estate/internal/check"
	"github.com/littlecedar/acme-estate/internal/client"
	"github.com/littlecedar/acme-estate/internal/config"
)

// version is set at build time with -ldflags "-X main.version=v0.1.0".
var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}

	switch args[0] {
	case "check":
		return cmdCheck(args[1:])
	case "help", "-h", "--help":
		printUsage()
		return 0
	case "version", "--version":
		fmt.Println("acme-estate", buildVersion())
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage()
		return 2
	}
}

// buildVersion prefers the ldflags value, then the module version from go install.
func buildVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

func printUsage() {
	fmt.Fprint(os.Stderr, `acme-estate: health checks for an acme-proxy admin listener

Usage:
  acme-estate check [flags]

Commands:
  check       Probe /health and /ready, expiring certificates and failed jobs
  version     Print version
  help        Show this help

Environment:
  ACME_ESTATE_BASE_URL              Admin listener base URL (required)
  ACME_ESTATE_USERNAME              Operator username (prefer a read-only viewer)
  ACME_ESTATE_PASSWORD              Operator password
  ACME_ESTATE_MFA_CODE              One-time TOTP or recovery code, if MFA is required
  ACME_ESTATE_INSECURE_SKIP_VERIFY  true to skip TLS verification (lab only)

Username and password are required unless only --health and --ready are enabled.

Exit codes:
  0  completed; nothing met --fail-on
  1  at least one finding met --fail-on
  2  usage, configuration, login or transport error

Run "acme-estate check -h" for check flags.
`)
}

func cmdCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	opts := check.DefaultOptions()
	fs.IntVar(&opts.ExpiringInDays, "expiring-in", opts.ExpiringInDays, "certificate expiry window in days")
	fs.BoolVar(&opts.HideSuperseded, "hide-superseded", opts.HideSuperseded, "omit certs already replaced by a newer order (use =false to include them)")
	fs.BoolVar(&opts.CheckHealth, "health", opts.CheckHealth, "probe GET /health")
	fs.BoolVar(&opts.CheckReady, "ready", opts.CheckReady, "probe GET /ready")
	fs.BoolVar(&opts.CheckExpiring, "expiring", opts.CheckExpiring, "list certificates expiring within --expiring-in days")
	fs.BoolVar(&opts.CheckFailedJobs, "failed-jobs", opts.CheckFailedJobs, "list failed background jobs")
	fs.IntVar(&opts.AuditFailureLimit, "audit-failure-limit", 0, "if >0, report when the audit failure total exceeds this")
	fs.StringVar(&opts.FailOn, "fail-on", opts.FailOn, "exit 1 if any finding is at or above: none|info|low|moderate|high|critical")
	asJSON := fs.Bool("json", false, "print one JSON report to stdout")
	quiet := fs.Bool("quiet", false, "print findings only")

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected arguments: %v\n", fs.Args())
		return 2
	}

	cfg, err := config.LoadFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		return 2
	}

	cli, err := client.New(cfg.BaseURL, cfg.InsecureSkipVerify)
	if err != nil {
		fmt.Fprintf(os.Stderr, "client: %v\n", err)
		return 2
	}

	var progress io.Writer = os.Stderr
	if *quiet {
		progress = nil
	}
	runner := &check.Runner{
		Client: cli,
		Credentials: check.Credentials{
			Username: cfg.Username,
			Password: cfg.Password,
			MFACode:  cfg.MFACode,
		},
		Log: progress,
	}
	if !*quiet {
		fmt.Fprintf(os.Stderr, "checking %s\n", cfg.BaseURL)
	}
	report, err := runner.Run(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "check: %v\n", err)
		return 2
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(os.Stderr, "encode: %v\n", err)
			return 2
		}
	} else {
		for _, f := range report.Findings {
			fmt.Println(check.FormatHuman(f))
		}
		if !*quiet {
			if report.AuthSkipped {
				fmt.Fprintln(os.Stderr, "skipped authenticated checks: listener is not healthy")
			}
			fmt.Fprintf(os.Stderr, "findings=%d failed=%v failOn=%s expiringWindowDays=%d expiringTotal=%d hiddenSuperseded=%d\n",
				report.FindingCount, report.Failed, report.FailOn, report.ExpiringDays, report.ExpiringTotal, report.ExpiringHidden)
		}
	}

	if report.Failed {
		return 1
	}
	return 0
}
