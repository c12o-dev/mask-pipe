// Command mask-pipe redacts secrets from terminal output.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/signal"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/c12o-dev/mask-pipe/internal/config"
	"github.com/c12o-dev/mask-pipe/internal/engine"
	"github.com/c12o-dev/mask-pipe/internal/runcmd"
	"github.com/c12o-dev/mask-pipe/patterns"
)

var (
	version = "dev"
	commit  = "none"
)

const usage = `mask-pipe: redact secrets from terminal output

Usage:
  <command> 2>&1 | mask-pipe [flags]
  mask-pipe [flags] run -- <command> [args...]
  mask-pipe <subcommand>

Flags:
  -h, --help               show this help and exit
  -V, --version            show version and exit
      --config <path>      path to config file (default: auto-detect)
      --secret-env <name>  also redact the value of this environment
                           variable (repeatable)
      --mask-char <c>      draw secrets as this character, not as a label
      --show-tail <N>      show up to N final characters of a secret
      --dry-run            mark secrets without hiding them
      --no-color           disable ANSI color (also: NO_COLOR env var)

Subcommands:
  run             run a command and redact its stdout and stderr
  list-patterns   print all built-in and custom patterns
  doctor          check the configuration and test every pattern
  version         print version and build info

Examples:
  docker logs -f app 2>&1 | mask-pipe
  mask-pipe --secret-env DB_PASS run -- ./deploy.sh
`

const (
	exitError = 1
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type options struct {
	configPath string
	maskChar   string
	showTail   int
	dryRun     bool
	noColor    bool
	secretEnv  []string
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var (
		o           options
		showHelp    bool
		showVersion bool
	)
	fs := flag.NewFlagSet("mask-pipe", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&showHelp, "help", false, "")
	fs.BoolVar(&showHelp, "h", false, "")
	fs.BoolVar(&showVersion, "version", false, "")
	fs.BoolVar(&showVersion, "V", false, "")
	fs.StringVar(&o.configPath, "config", "", "")
	fs.StringVar(&o.maskChar, "mask-char", "", "")
	fs.IntVar(&o.showTail, "show-tail", -1, "")
	fs.BoolVar(&o.dryRun, "dry-run", false, "")
	fs.BoolVar(&o.noColor, "no-color", false, "")
	fs.Func("secret-env", "", func(name string) error {
		o.secretEnv = append(o.secretEnv, name)
		return nil
	})

	usageError := func(err error) int {
		fmt.Fprintf(stderr, "mask-pipe: %v\n%s", err, usage)
		return exitUsage
	}
	if err := fs.Parse(args); err != nil {
		return usageError(err)
	}
	var argv []string
	subcommand := fs.Arg(0)
	if subcommand == "run" { // flags may also follow "run"
		if err := fs.Parse(fs.Args()[1:]); err != nil {
			return usageError(err)
		}
		argv = fs.Args()
	}
	versionJSON := false
	switch subcommand {
	case "doctor", "list-patterns", "version":
		rest := fs.Args()[1:]
		if subcommand == "version" {
			versionJSON = slices.Contains(rest, "--json")
			rest = slices.DeleteFunc(slices.Clone(rest), func(a string) bool { return a == "--json" })
		}
		if err := fs.Parse(rest); err != nil {
			return usageError(err)
		}
		if fs.NArg() > 0 {
			return usageError(fmt.Errorf("%s takes no arguments, but got %q", subcommand, fs.Arg(0)))
		}
	}

	switch {
	case showHelp:
		fmt.Fprint(stdout, usage)
		return 0
	case showVersion:
		fmt.Fprintf(stdout, "mask-pipe %s (%s)\n", version, commit)
		return 0
	}

	switch subcommand {
	case "", "run":
	case "list-patterns":
		return cmdListPatterns(o.configPath, stdout, stderr)
	case "doctor":
		return cmdDoctor(o.configPath, stdout)
	case "version":
		return cmdVersion(versionJSON, stdout)
	default:
		return usageError(fmt.Errorf("unknown subcommand %q", subcommand))
	}
	if subcommand == "run" && len(argv) == 0 {
		return usageError(fmt.Errorf("run needs a command, as in: mask-pipe run -- make test"))
	}

	cfg, err := config.Load(o.configPath, patterns.IDs())
	if err != nil {
		fmt.Fprintf(stderr, "mask-pipe: %v\n", err)
		return exitError
	}
	for _, w := range cfg.Warnings {
		fmt.Fprintf(stderr, "mask-pipe: %s\n", w)
	}
	if o.maskChar != "" {
		cfg.Display.MaskChar = o.maskChar
	}
	if len([]rune(cfg.Display.MaskChar)) > 1 {
		return usageError(fmt.Errorf("--mask-char must be a single character"))
	}
	if o.showTail >= 0 {
		cfg.Display.ShowTail = o.showTail
	}

	known, err := readSecretEnv(o.secretEnv)
	if err != nil {
		fmt.Fprintf(stderr, "mask-pipe: %v\n", err)
		return exitError
	}

	opts := engineOptions(cfg)
	opts.KnownValues = known
	opts.Display.DryRun = o.dryRun
	opts.Display.Color = cfg.Display.Color && !o.noColor && os.Getenv("NO_COLOR") == "" && runcmd.IsTerminal(stdout)
	e := engine.New(opts)

	if subcommand == "run" {
		return runcmd.Run(e, argv, stdin, stdout, stderr)
	}
	if !runcmd.IsTerminal(stdin) {
		// Ctrl-C reaches the whole pipeline. Keep reading so that what the
		// command prints while it stops still arrives, redacted.
		signal.Ignore(os.Interrupt)
	}
	if _, err := e.Pump(stdout, stdin); err != nil {
		fmt.Fprintf(stderr, "mask-pipe: %v\n", err)
		return exitError
	}
	return 0
}

// readSecretEnv returns the values of the named variables. A variable that
// cannot be redacted is an error: carrying on would show the secret that the
// user asked to hide.
func readSecretEnv(names []string) ([]string, error) {
	var values []string
	for _, n := range names {
		v := os.Getenv(n)
		if v == "" {
			return nil, fmt.Errorf("--secret-env %s: the variable is not set in this environment", n)
		}
		if len(strings.TrimSpace(v)) < engine.MinKnownValue {
			return nil, fmt.Errorf("--secret-env %s: the value is shorter than %d characters and would match ordinary text", n, engine.MinKnownValue)
		}
		values = append(values, v)
	}
	return values, nil
}

func engineOptions(cfg *config.Config) engine.Options {
	o := engine.Options{
		PrivateKeys: cfg.IsBuiltinEnabled(patterns.PrivateKeyID),
		Allowlist:   cfg.AllowlistRegexps(),
		Custom:      cfg.CustomRules(),
		Display:     engine.Display{MaskChar: cfg.Display.MaskChar, ShowTail: cfg.Display.ShowTail},
	}
	for _, r := range patterns.Builtins {
		if cfg.IsBuiltinEnabled(r.ID) {
			o.Rules = append(o.Rules, r)
		}
	}
	return o
}

func cmdListPatterns(configPath string, stdout, stderr io.Writer) int {
	cfg, err := config.Load(configPath, patterns.IDs())
	if err != nil {
		fmt.Fprintf(stderr, "mask-pipe: %v\n", err)
		return exitError
	}
	status := func(id string) string {
		if cfg.IsBuiltinEnabled(id) {
			return "enabled"
		}
		return "disabled"
	}
	w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tSOURCE\tSTATUS\tDETECTS\tREGEX")
	fmt.Fprintf(w, "%s\tbuiltin\t%s\tPrivate key blocks\t(state machine)\n", patterns.PrivateKeyID, status(patterns.PrivateKeyID))
	for _, r := range patterns.Builtins {
		expr := "(scanner)"
		if r.Regex != nil {
			expr = r.Regex.String()
		}
		fmt.Fprintf(w, "%s\tbuiltin\t%s\t%s\t%s\n", r.ID, status(r.ID), r.Name, expr)
	}
	for _, c := range cfg.Custom {
		fmt.Fprintf(w, "custom:%s\tcustom\tenabled\t%s\t%s\n", c.Name, c.Name, c.Pattern)
	}
	w.Flush()
	return 0
}

func cmdDoctor(configPath string, stdout io.Writer) int {
	ok := true
	report := func(good bool, format string, args ...any) {
		mark := "ok"
		if !good {
			mark, ok = "x", false
		}
		fmt.Fprintf(stdout, mark+" "+format+"\n", args...)
	}

	cfg, err := config.Load(configPath, patterns.IDs())
	if err != nil {
		report(false, "Config: %v", err)
		fmt.Fprintln(stdout, "\nDoctor found problems.")
		return exitError
	}
	if cfg.Path == "" {
		report(true, "Config: using defaults (no config file found)")
	} else {
		report(true, "Config: loaded %s", cfg.Path)
	}
	for _, w := range cfg.Warnings {
		report(false, "%s", w)
	}

	enabled := 0
	for _, id := range patterns.IDs() {
		if cfg.IsBuiltinEnabled(id) {
			enabled++
		}
	}
	report(true, "Built-in patterns: %d/%d enabled", enabled, len(patterns.IDs()))
	if failed := selfTest(); len(failed) > 0 {
		report(false, "Self-test: these patterns miss their own examples: %s", strings.Join(failed, ", "))
	} else {
		report(true, "Self-test: every built-in pattern redacts its examples")
	}
	report(true, "Custom patterns: %d", len(cfg.Custom))
	if n := len(cfg.Allowlist); n > 0 {
		report(true, "Allowlist: %d entries are never redacted", n)
	}

	if ok {
		fmt.Fprintln(stdout, "\nAll checks passed.")
		return 0
	}
	fmt.Fprintln(stdout, "\nDoctor found problems.")
	return exitError
}

// selfTest generates a fake secret from every built-in example and returns the
// IDs of patterns that let one through.
func selfTest() (failed []string) {
	rng := rand.New(rand.NewPCG(rand.Uint64(), rand.Uint64()))
	leaks := func(e *engine.Engine, line, secret string) bool {
		var out strings.Builder
		s := e.NewStream(&out)
		io.WriteString(s, line)
		s.Close()
		return strings.Contains(out.String(), secret)
	}
	for _, r := range patterns.Builtins {
		e := engine.New(engine.Options{Rules: []patterns.Rule{r}})
		for _, tmpl := range r.Examples {
			line, start, end := patterns.Expand(tmpl, rng)
			if leaks(e, line, line[start:end]) {
				failed = append(failed, r.ID)
				break
			}
		}
	}
	line, start, end := patterns.Expand("-----BEGIN PRIVATE KEY-----\n<<{b64:64}>>", rng)
	if leaks(engine.New(engine.Options{PrivateKeys: true}), line, line[start:end]) {
		failed = append(failed, patterns.PrivateKeyID)
	}
	return failed
}

func cmdVersion(asJSON bool, stdout io.Writer) int {
	if asJSON {
		json.NewEncoder(stdout).Encode(struct {
			Version string `json:"version"`
			Commit  string `json:"commit"`
		}{version, commit})
		return 0
	}
	fmt.Fprintf(stdout, "mask-pipe %s (%s)\n", version, commit)
	return 0
}
