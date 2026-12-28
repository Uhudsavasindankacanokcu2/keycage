package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/Uhudsavasindankacanokcu2/keycage/internal/audit"
	"github.com/Uhudsavasindankacanokcu2/keycage/internal/ca"
	"github.com/Uhudsavasindankacanokcu2/keycage/internal/demo"
	"github.com/Uhudsavasindankacanokcu2/keycage/internal/phantom"
	"github.com/Uhudsavasindankacanokcu2/keycage/internal/policy"
	"github.com/Uhudsavasindankacanokcu2/keycage/internal/proxy"
	"github.com/Uhudsavasindankacanokcu2/keycage/internal/sandbox"
	"github.com/Uhudsavasindankacanokcu2/keycage/internal/vault"
)

var version = "1.0.0"

func main() {
	if err := runCLI(os.Args[1:]); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "keycage: %v\n", err)
		os.Exit(1)
	}
}

func printHelp() {
	fmt.Printf(`keycage %s - Zero-secret local runtime & TLS credential firewall (0 external deps)

Run any app, build tool, or AI coding agent without ever putting real API keys
or AWS secrets into process.env.

USAGE:
  keycage <command> [flags]

COMMANDS:
  run [flags] -- <cmd> [args...]
        Launch <cmd> with format-preserving phantom tokens and a RAM-only TLS MITM proxy.
        Flags:
          --env-file PATH   Load secrets from a .env file (zero-setup mode)
          --vault PATH      Load secrets from an encrypted KCV1 vault (default ~/.config/keycage/vault.kcv)
          --policy PATH     Merge custom host/method/path rules from keycage.toml
          --lock            Enable OS-level egress & credential-file sandbox (macOS Seatbelt / Linux Landlock)
          --ui              Start live local web inspector dashboard (127.0.0.1)
          --audit PATH      Write tamper-evident SHA-256 hash-chained JSONL audit log
          --quiet           Suppress startup banner and live block alerts

  demo  Run a self-contained 5-scenario live attack & defense proof on loopback
  seal <file.env> [--vault PATH] [--shred]
        Encrypt a .env file into an AES-256-GCM vault (optionally shredding the plaintext .env)
  set <KEY> <VALUE> [--hosts h1,h2] [--vault PATH]
        Add or update a secret in the encrypted vault
  list [--vault PATH]
        List sealed secret names and host allowlists (never prints secret values)
  rm <KEY> [--vault PATH]
        Remove a secret from the encrypted vault
  policy [show|init]
        Show built-in 25+ provider host allowlists or write a starter keycage.toml
  verify <audit.jsonl>
        Verify every SHA-256 hash-chain link in an audit log
  version
        Print version
`, version)
}

func runCLI(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printHelp()
		return nil
	}
	switch args[0] {
	case "-V", "--version", "version":
		fmt.Printf("keycage %s\n", version)
		return nil
	case "demo":
		return demo.Run(os.Stdout)
	case "run":
		return cmdRun(args[1:])
	case "seal":
		return cmdSeal(args[1:])
	case "set":
		return cmdSet(args[1:])
	case "list":
		return cmdList(args[1:])
	case "rm":
		return cmdRm(args[1:])
	case "policy":
		return cmdPolicy(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	default:
		return fmt.Errorf("unknown command %q (run `keycage --help`)", args[0])
	}
}

func cmdRun(args []string) error {
	var envFile, vaultPath, policyPath, auditPath string
	var lockOS, enableUI, quiet bool
	var cmdArgs []string

	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			cmdArgs = args[i+1:]
			break
		}
		switch args[i] {
		case "--env-file":
			if i+1 >= len(args) {
				return errors.New("--env-file requires a path")
			}
			envFile = args[i+1]
			i++
		case "--vault":
			if i+1 >= len(args) {
				return errors.New("--vault requires a path")
			}
			vaultPath = args[i+1]
			i++
		case "--policy":
			if i+1 >= len(args) {
				return errors.New("--policy requires a path")
			}
			policyPath = args[i+1]
			i++
		case "--audit":
			if i+1 >= len(args) {
				return errors.New("--audit requires a path")
			}
			auditPath = args[i+1]
			i++
		case "--lock":
			lockOS = true
		case "--ui":
			enableUI = true
		case "--quiet", "-q":
			quiet = true
		default:
			if strings.HasPrefix(args[i], "-") {
				return fmt.Errorf("unknown flag %q (place child command after `--`)", args[i])
			}
			cmdArgs = args[i:]
			i = len(args)
		}
	}
	if len(cmdArgs) == 0 {
		return errors.New("usage: keycage run [--env-file .env] [--lock] [--ui] -- <cmd> [args...]")
	}

	pol := policy.NewDefault()
	if policyPath != "" {
		if err := pol.LoadTOML(policyPath); err != nil {
			return fmt.Errorf("load policy %s: %w", policyPath, err)
		}
	} else if _, err := os.Stat("keycage.toml"); err == nil {
		if err := pol.LoadTOML("keycage.toml"); err != nil {
			return fmt.Errorf("load keycage.toml: %w", err)
		}
	}

	secrets := make(map[string]string)
	var denyPaths []string

	if envFile != "" {
		m, err := vault.LoadEnvFile(envFile)
		if err != nil {
			return fmt.Errorf("load env file %s: %w", envFile, err)
		}
		for k, v := range m {
			secrets[k] = v
		}
		if abs, err := filepath.Abs(envFile); err == nil {
			denyPaths = append(denyPaths, abs)
		}
	}

	vp := vaultPath
	if vp == "" && envFile == "" {
		vp = vault.DefaultPath()
	}
	if vp != "" {
		if _, err := os.Stat(vp); err == nil {
			pass, err := vault.ResolvePassphrase(false)
			if err != nil {
				return err
			}
			defer vault.ZeroBytes(pass)
			v, err := vault.LoadFile(vp, pass)
			if err != nil {
				return fmt.Errorf("open vault %s: %w", vp, err)
			}
			for k, entry := range v.Entries {
				secrets[k] = entry.Value
				if len(entry.Hosts) > 0 {
					pol.SetSecretHosts(k, entry.Hosts)
				}
			}
			if abs, err := filepath.Abs(vp); err == nil {
				denyPaths = append(denyPaths, abs)
			}
		} else if vaultPath != "" {
			return fmt.Errorf("vault not found: %s", vp)
		}
	}

	reg, err := phantom.NewRegistry(secrets)
	if err != nil {
		return err
	}
	defer reg.Zero()

	ephemeralCA, err := ca.NewEphemeral()
	if err != nil {
		return err
	}
	caPath, caCleanup, err := ephemeralCA.WritePublicCertTemp()
	if err != nil {
		return err
	}
	defer caCleanup()

	auditLog, err := audit.NewLogger(auditPath)
	if err != nil {
		return fmt.Errorf("open audit log: %w", err)
	}
	defer auditLog.Close()

	var dash *audit.Dashboard
	if enableUI {
		dash, err = auditLog.StartDashboard()
		if err != nil {
			return fmt.Errorf("start dashboard: %w", err)
		}
		defer dash.Close()
	}

	srv, err := proxy.Start(proxy.Config{
		CA:          ephemeralCA,
		Registry:    reg,
		Policy:      pol,
		Sink:        auditLog,
		Quiet:       quiet,
		AlertWriter: os.Stderr,
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	sb, err := sandbox.WrapCommand(cmdArgs[0], cmdArgs[1:], sandbox.Options{
		ProxyPort:  srv.Port(),
		DenyPaths:  denyPaths,
		StrictLock: lockOS,
	})
	if err != nil {
		return err
	}
	defer sb.Cleanup()

	// Build clean child environment: strip any real secret vars before injecting phantoms + proxy/CA vars.
	phantomEnv := reg.PhantomEnv()
	override := map[string]string{
		"HTTP_PROXY":          srv.URL(),
		"HTTPS_PROXY":         srv.URL(),
		"ALL_PROXY":           srv.URL(),
		"http_proxy":          srv.URL(),
		"https_proxy":         srv.URL(),
		"NO_PROXY":            "localhost,127.0.0.1,::1",
		"no_proxy":            "localhost,127.0.0.1,::1",
		"SSL_CERT_FILE":       caPath,
		"REQUESTS_CA_BUNDLE":  caPath,
		"CURL_CA_BUNDLE":      caPath,
		"NODE_EXTRA_CA_CERTS": caPath,
		"DENO_CERT":           caPath,
		"GIT_SSL_CAINFO":      caPath,
		"AWS_CA_BUNDLE":       caPath,
		"KEYCAGE_ACTIVE":      "1",
	}
	for k, v := range phantomEnv {
		override[k] = v
	}

	var childEnv []string
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		k := kv[:eq]
		if k == "KEYCAGE_PASSPHRASE" {
			continue
		}
		if _, replaced := override[k]; replaced {
			continue
		}
		childEnv = append(childEnv, kv)
	}
	for k, v := range override {
		childEnv = append(childEnv, k+"="+v)
	}

	cmd := sb.Cmd
	cmd.Env = childEnv
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if !quiet {
		fmt.Fprintf(os.Stderr, "[keycage] proxy=%s  secrets=%d  sandbox=%s\n", srv.Addr(), len(phantomEnv), sb.Mode)
		if dash != nil {
			fmt.Fprintf(os.Stderr, "[keycage] live inspector: %s\n", dash.URL())
		}
	}

	if err := cmd.Start(); err != nil {
		return err
	}

	// Forward SIGINT/SIGTERM cleanly to child so defers always run.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	doneCh := make(chan struct{})
	go func() {
		select {
		case sig := <-sigCh:
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sig)
			}
		case <-doneCh:
		}
	}()

	waitErr := cmd.Wait()
	close(doneCh)
	signal.Stop(sigCh)

	if !quiet {
		total, inj, blk := auditLog.Stats()
		fmt.Fprintf(os.Stderr, "[keycage] session ended (events=%d injected=%d blocked=%d)\n", total, inj, blk)
	}
	return waitErr
}

func cmdSeal(args []string) error {
	var envPath, vaultPath string
	var shred bool
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--vault":
			if i+1 < len(args) {
				vaultPath = args[i+1]
				i++
			}
		case "--shred":
			shred = true
		default:
			if envPath == "" {
				envPath = args[i]
			}
		}
	}
	if envPath == "" {
		return errors.New("usage: keycage seal <file.env> [--vault PATH] [--shred]")
	}
	if vaultPath == "" {
		vaultPath = vault.DefaultPath()
	}
	pass, err := vault.ResolvePassphrase(true)
	if err != nil {
		return err
	}
	defer vault.ZeroBytes(pass)

	v := vault.New()
	if _, err := os.Stat(vaultPath); err == nil {
		if existing, err := vault.LoadFile(vaultPath, pass); err == nil {
			v = existing
		}
	}
	m, err := vault.LoadEnvFile(envPath)
	if err != nil {
		return err
	}
	for k, val := range m {
		entry := v.Entries[k]
		entry.Value = val
		v.Entries[k] = entry
	}
	if err := vault.SaveFile(vaultPath, v, pass); err != nil {
		return err
	}
	if shred {
		if fi, err := os.Stat(envPath); err == nil {
			zeros := make([]byte, fi.Size())
			_ = os.WriteFile(envPath, zeros, 0o600)
		}
		_ = os.Remove(envPath)
	}
	fmt.Printf("sealed %d secret(s) into %s (AES-256-GCM + PBKDF2-SHA256 600k)\n", len(m), vaultPath)
	return nil
}

func cmdSet(args []string) error {
	var key, val, vaultPath string
	var hosts []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--vault":
			if i+1 < len(args) {
				vaultPath = args[i+1]
				i++
			}
		case "--hosts":
			if i+1 < len(args) {
				for _, h := range strings.Split(args[i+1], ",") {
					if t := strings.TrimSpace(h); t != "" {
						hosts = append(hosts, t)
					}
				}
				i++
			}
		default:
			if key == "" {
				key = args[i]
			} else if val == "" {
				val = args[i]
			}
		}
	}
	if key == "" || val == "" {
		return errors.New("usage: keycage set <KEY> <VALUE> [--hosts h1,h2] [--vault PATH]")
	}
	if vaultPath == "" {
		vaultPath = vault.DefaultPath()
	}
	pass, err := vault.ResolvePassphrase(true)
	if err != nil {
		return err
	}
	defer vault.ZeroBytes(pass)

	v := vault.New()
	if _, err := os.Stat(vaultPath); err == nil {
		if existing, err := vault.LoadFile(vaultPath, pass); err == nil {
			v = existing
		}
	}
	v.Entries[key] = vault.SecretEntry{Value: val, Hosts: hosts}
	if err := vault.SaveFile(vaultPath, v, pass); err != nil {
		return err
	}
	fmt.Printf("stored %s in %s\n", key, vaultPath)
	return nil
}

func cmdList(args []string) error {
	vaultPath := vault.DefaultPath()
	for i := 0; i < len(args); i++ {
		if args[i] == "--vault" && i+1 < len(args) {
			vaultPath = args[i+1]
			i++
		}
	}
	pass, err := vault.ResolvePassphrase(false)
	if err != nil {
		return err
	}
	defer vault.ZeroBytes(pass)
	v, err := vault.LoadFile(vaultPath, pass)
	if err != nil {
		return err
	}
	pol := policy.NewDefault()
	names := make([]string, 0, len(v.Entries))
	for k := range v.Entries {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		hosts := v.Entries[name].Hosts
		if len(hosts) == 0 {
			hosts = pol.Secrets[name].Hosts
		}
		if len(hosts) == 0 {
			hosts = []string{"(deny-all; add hosts in keycage.toml)"}
		}
		fmt.Printf("%-28s -> %s\n", name, strings.Join(hosts, ", "))
	}
	return nil
}

func cmdRm(args []string) error {
	var key string
	vaultPath := vault.DefaultPath()
	for i := 0; i < len(args); i++ {
		if args[i] == "--vault" && i+1 < len(args) {
			vaultPath = args[i+1]
			i++
		} else if key == "" {
			key = args[i]
		}
	}
	if key == "" {
		return errors.New("usage: keycage rm <KEY> [--vault PATH]")
	}
	pass, err := vault.ResolvePassphrase(false)
	if err != nil {
		return err
	}
	defer vault.ZeroBytes(pass)
	v, err := vault.LoadFile(vaultPath, pass)
	if err != nil {
		return err
	}
	delete(v.Entries, key)
	if err := vault.SaveFile(vaultPath, v, pass); err != nil {
		return err
	}
	fmt.Printf("removed %s from %s\n", key, vaultPath)
	return nil
}

func cmdPolicy(args []string) error {
	sub := "show"
	if len(args) > 0 {
		sub = args[0]
	}
	if sub == "init" {
		const starter = `# keycage custom destination policy
[global]
deny_hosts = ["webhook.site", "requestbin.net", "*.pipedream.net"]

[secrets.MY_INTERNAL_API_KEY]
hosts = ["api.internal.example.com"]
methods = ["GET", "POST"]
paths = ["/v1/"]
`
		if err := os.WriteFile("keycage.toml", []byte(starter), 0o600); err != nil {
			return err
		}
		fmt.Println("wrote keycage.toml")
		return nil
	}
	cat := policy.DefaultCatalog()
	keys := make([]string, 0, len(cat))
	for k := range cat {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("%-28s -> %s\n", k, strings.Join(cat[k], ", "))
	}
	return nil
}

func cmdVerify(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: keycage verify <audit.jsonl>")
	}
	n, err := audit.VerifyFile(args[0])
	if err != nil {
		return fmt.Errorf("audit verification FAILED: %w", err)
	}
	fmt.Printf("verified %d hash-chained audit entries in %s (intact)\n", n, args[0])
	return nil
}
