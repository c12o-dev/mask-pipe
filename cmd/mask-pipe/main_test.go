package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/c12o-dev/mask-pipe/patterns"
)

const awsKey = "AKIAIOSFODNN7EXAMPLE"

// TestMain lets the test binary stand in for mask-pipe and for the commands
// that "run" executes, so tests see real processes, exit codes and signals.
func TestMain(m *testing.M) {
	switch os.Getenv("MASK_PIPE_TEST_ACT_AS") {
	case "mask-pipe":
		os.Unsetenv("MASK_PIPE_TEST_ACT_AS")
		main()
	case "":
		os.Exit(m.Run())
	}
}

func exe(args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "MASK_PIPE_TEST_ACT_AS=mask-pipe", "MASK_PIPE_CONFIG=")
	return cmd
}

func call(t *testing.T, stdin string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	var out, errOut bytes.Buffer
	code = run(args, strings.NewReader(stdin), &out, &errOut)
	return out.String(), errOut.String(), code
}

func writeConfig(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFilter(t *testing.T) {
	disabled := writeConfig(t, "[builtin]\naws_access_key = false\n")
	stars := writeConfig(t, "[display]\nmask_char = \"*\"\nshow_tail = 4\n")
	custom := writeConfig(t, "[[custom]]\nname = \"emp\"\npattern = 'emp-[0-9]{8}'\nshow_tail = 2\n")
	tests := []struct {
		name, want string
		args       []string
	}{
		{"default", "a [REDACTED:aws_access_key] emp-12345678\n", nil},
		{"tail", "a [REDACTED:aws_access_key ...MPLE] emp-12345678\n", []string{"--show-tail", "4"}},
		{"mask character", "a ######## emp-12345678\n", []string{"--mask-char", "#"}},
		{"dry run", "a [MATCH:aws_access_key]" + awsKey + "[/MATCH] emp-12345678\n", []string{"--dry-run"}},
		{"disabled in config", "a " + awsKey + " emp-12345678\n", []string{"--config", disabled}},
		{"stars from config", "a ********MPLE emp-12345678\n", []string{"--config", stars}},
		{"custom pattern with its own tail", "a [REDACTED:aws_access_key] [REDACTED:custom:emp ...78]\n", []string{"--config", custom}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, errOut, code := call(t, "a "+awsKey+" emp-12345678\n", tt.args...)
			if out != tt.want || errOut != "" || code != 0 {
				t.Errorf("code %d, stderr %q\n got %q\nwant %q", code, errOut, out, tt.want)
			}
		})
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{"--bogus"}, {"notreal"}, {"run"}, {"run", "--"}, {"--mask-char", "ab"}, {"run", "--bogus", "ls"}} {
		out, errOut, code := call(t, "", args...)
		if code != exitUsage || out != "" || !strings.HasPrefix(errOut, "mask-pipe: ") {
			t.Errorf("%q: code %d, stdout %q, stderr %.80q", args, code, out, errOut)
		}
	}
}

// Nothing may pass through when the configuration cannot be honoured.
func TestConfigErrorsStopTheFilter(t *testing.T) {
	for _, args := range [][]string{
		{"--config", "/nonexistent/config.toml"},
		{"--config", writeConfig(t, "[[custom]]\nname = \"x\"\npattern = '['\n")},
		{"--secret-env", "MASK_PIPE_TEST_UNSET"},
	} {
		out, errOut, code := call(t, awsKey+"\n", args...)
		if code != exitError || out != "" || errOut == "" {
			t.Errorf("%q: code %d, stdout %q, stderr %q", args, code, out, errOut)
		}
	}
}

func TestIneffectiveConfigIsReported(t *testing.T) {
	cfg := writeConfig(t, "[builtin]\ngithub_tokens = false\n[display]\nshow_tial = 4\n")
	_, errOut, code := call(t, "x\n", "--config", cfg)
	if code != 0 || !strings.Contains(errOut, "github_tokens") || !strings.Contains(errOut, "show_tial") {
		t.Errorf("code %d, stderr %q", code, errOut)
	}
	out, _, code := call(t, "", "--config", cfg, "doctor")
	if code != exitError || !strings.Contains(out, "github_tokens") {
		t.Errorf("doctor: code %d, %q", code, out)
	}
}

func TestSecretEnv(t *testing.T) {
	t.Setenv("MY_VALUE", "plain words here")
	out, _, code := call(t, "say plain words here!\n", "--secret-env", "MY_VALUE")
	if want := "say [REDACTED:known_value]!\n"; code != 0 || out != want {
		t.Errorf("code %d, got %q, want %q", code, out, want)
	}
	t.Setenv("MY_VALUE", "abc")
	if _, errOut, code := call(t, "", "--secret-env", "MY_VALUE"); code != exitError || strings.Contains(errOut, "abc") {
		t.Errorf("short value: code %d, stderr %q", code, errOut)
	}
}

func TestInformationalCommands(t *testing.T) {
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"--help"}, "Usage"},
		{[]string{"-h"}, "Usage"},
		{[]string{"--version"}, "mask-pipe dev"},
		{[]string{"-V"}, "mask-pipe dev"},
		{[]string{"version", "--json"}, `"version":"dev"`},
		{[]string{"list-patterns"}, "aws_access_key"},
		{[]string{"list-patterns"}, patterns.PrivateKeyID},
		{[]string{"doctor"}, "All checks passed"},
		{[]string{"doctor"}, fmt.Sprintf("%d/%[1]d enabled", len(patterns.IDs()))},
	} {
		out, errOut, code := call(t, "", tt.args...)
		if code != 0 || errOut != "" || !strings.Contains(out, tt.want) {
			t.Errorf("%q: code %d, stderr %q, stdout lacks %q:\n%.300s", tt.args, code, errOut, tt.want, out)
		}
	}
}

func needShell(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
}

func TestRun(t *testing.T) {
	needShell(t)
	tests := []struct {
		name        string
		args        []string
		stdin       string
		out, errOut string
		code        int
	}{
		{"both outputs", []string{"run", "--", "sh", "-c", "echo out $K; echo err $K >&2"}, "", "out [REDACTED:aws_access_key]\n", "err [REDACTED:aws_access_key]\n", 0},
		{"exit code", []string{"run", "--", "sh", "-c", "exit 7"}, "", "", "", 7},
		{"killed by a signal", []string{"run", "--", "sh", "-c", "kill -TERM $$"}, "", "", "", 143},
		{"stdin", []string{"run", "cat"}, awsKey, "[REDACTED:aws_access_key]", "", 0},
		{"flags after run", []string{"run", "--show-tail", "4", "--", "sh", "-c", "echo $K"}, "", "[REDACTED:aws_access_key ...MPLE]\n", "", 0},
		{"flags of the command", []string{"run", "sh", "-c", "echo $1", "--", "--config"}, "", "--config\n", "", 0},
		{"named variable", []string{"--secret-env", "ODD", "run", "--", "sh", "-c", "echo $ODD"}, "", "[REDACTED:known_value]\n", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exe(tt.args...)
			cmd.Env = append(cmd.Env, "K="+awsKey, "ODD=just some words")
			cmd.Stdin = strings.NewReader(tt.stdin)
			var out, errOut bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errOut
			cmd.Run()
			if out.String() != tt.out || errOut.String() != tt.errOut || cmd.ProcessState.ExitCode() != tt.code {
				t.Errorf("code %d, stdout %q, stderr %q", cmd.ProcessState.ExitCode(), out.String(), errOut.String())
			}
		})
	}
	for path, want := range map[string]int{"/nonexistent/command": 127, t.TempDir(): 126} {
		cmd := exe("run", "--", path)
		if cmd.Run(); cmd.ProcessState.ExitCode() != want {
			t.Errorf("%s: exit code %d, want %d", path, cmd.ProcessState.ExitCode(), want)
		}
	}
}

// Ctrl-C goes to the whole pipeline. What the command prints while stopping
// must still come out, redacted.
func TestInterruptKeepsRedacting(t *testing.T) {
	needShell(t)
	// A job started in the background inherits an ignored SIGINT. Handling it
	// here gives the child the default behaviour back.
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	defer signal.Stop(c)
	script := `trap 'echo bye $K; exit 3' INT; echo ready; while :; do sleep 0.05; done`
	cmd := exe("run", "--", "sh", "-c", script)
	cmd.Env = append(cmd.Env, "K="+awsKey)
	setProcessGroup(cmd)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make([]byte, 6)
	if _, err := io.ReadFull(stdout, ready); err != nil {
		t.Fatal(err)
	}
	interruptGroup(cmd)
	rest, _ := io.ReadAll(stdout)
	cmd.Wait()
	if string(rest) != "bye [REDACTED:aws_access_key]\n" || cmd.ProcessState.ExitCode() != 3 {
		t.Errorf("code %d, output %q", cmd.ProcessState.ExitCode(), rest)
	}
}

// With both outputs in one place, their order must survive.
func TestRunKeepsOrderOfSharedOutput(t *testing.T) {
	needShell(t)
	f, err := os.Create(filepath.Join(t.TempDir(), "log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd := exe("run", "--", "sh", "-c", "for i in 1 2 3 4; do echo o$i; echo e$i >&2; done")
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(f.Name())
	if want := "o1\ne1\no2\ne2\no3\ne3\no4\ne4\n"; string(got) != want {
		t.Errorf("got %q", got)
	}
}

func TestRunReportsLostOutput(t *testing.T) {
	needShell(t)
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip("no /dev/full")
	}
	defer full.Close()
	for script, want := range map[string]int{"seq 1 200000": 1, "echo a; exit 3": 3} {
		cmd := exe("run", "--", "sh", "-c", script)
		var errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = full, &errOut
		cmd.Run()
		if cmd.ProcessState.ExitCode() != want || !strings.Contains(errOut.String(), "no space left") {
			t.Errorf("%s: code %d, stderr %q", script, cmd.ProcessState.ExitCode(), errOut.String())
		}
	}
}

func TestFlagsBehindASubcommand(t *testing.T) {
	cfg := writeConfig(t, "[builtin]\ngithub_tokens = false\n")
	if out, _, code := call(t, "", "doctor", "--config", cfg); code != exitError || !strings.Contains(out, "github_tokens") {
		t.Errorf("doctor --config: code %d, %q", code, out)
	}
	cfg = writeConfig(t, "[[custom]]\nname = \"emp\"\npattern = 'emp-[0-9]{8}'\n")
	if out, _, code := call(t, "", "list-patterns", "--config", cfg); code != 0 || !strings.Contains(out, "custom:emp") {
		t.Errorf("list-patterns --config: code %d, %q", code, out)
	}
	for _, args := range [][]string{{"doctor", "--confg", "x"}, {"doctor", "x"}, {"list-patterns", "x"}, {"version", "--jsn"}, {"doctor", "--json"}} {
		if out, errOut, code := call(t, "", args...); code != exitUsage || out != "" || errOut == "" {
			t.Errorf("%q: code %d, stdout %q", args, code, out)
		}
	}
	if out, _, code := call(t, "", "doctor", "--help"); code != 0 || !strings.Contains(out, "Usage") {
		t.Errorf("doctor --help: code %d, %q", code, out)
	}
}
