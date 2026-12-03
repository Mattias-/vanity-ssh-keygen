package keygen

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen/ed25519"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen/mldsa44ed25519"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen/rsa"
)

func TestSshAdd_RSA2048(t *testing.T) {
	if os.Getenv("CI") != "" {
		t.Skip("Skipping testing in CI environment")
	}
	SSHAddCompatible(t, rsa.New(2048))
}

func TestSshAdd_RSA4096(t *testing.T) {
	if os.Getenv("CI") != "" {
		t.Skip("Skipping testing in CI environment")
	}
	SSHAddCompatible(t, rsa.New(4096))
}

func TestSshAdd_ED25519(t *testing.T) {
	if os.Getenv("CI") != "" {
		t.Skip("Skipping testing in CI environment")
	}
	SSHAddCompatible(t, ed25519.New())
}

func TestSshAdd_MLDSA44ED25519(t *testing.T) {
	if os.Getenv("CI") != "" {
		t.Skip("Skipping testing in CI environment")
	}
	SSHAddCompatible(t, mldsa44ed25519.New())
}

func startTestSSHAgent(t *testing.T) string {
	t.Helper()

	// Use a short directory path so the Unix socket path stays well under the
	// 104-byte sun_path limit on macOS.
	sockDir, err := os.MkdirTemp("", "vanity-ssh-agent-*")
	if err != nil {
		t.Fatalf("failed to create temp dir for ssh-agent: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(sockDir)
	})

	sockPath := filepath.Join(sockDir, "agent.sock")
	// #nosec G204
	agentCmd := exec.Command("ssh-agent", "-D", "-a", sockPath)
	if err := agentCmd.Start(); err != nil {
		t.Fatalf("failed to start isolated ssh-agent: %v", err)
	}
	t.Cleanup(func() {
		_ = agentCmd.Process.Kill()
		_ = agentCmd.Wait()
	})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sockPath); err == nil {
			return sockPath
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for ssh-agent socket %s", sockPath)
	return ""
}

func envWithSSHAuthSock(sockPath string) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if !strings.HasPrefix(kv, "SSH_AUTH_SOCK=") {
			out = append(out, kv)
		}
	}
	return append(out, "SSH_AUTH_SOCK="+sockPath)
}

func SSHAddCompatible(t *testing.T, k SSHKey) {
	t.Helper()

	sockPath := startTestSSHAgent(t)

	k.Generate()
	pk := k.SSHPrivkey()

	keyfile := filepath.Join(t.TempDir(), "k")
	err := os.WriteFile(keyfile, pk, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	// #nosec G204
	cmd := exec.Command("ssh-add", "-t", "1", keyfile)
	cmd.Env = envWithSSHAuthSock(sockPath)
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if eerr, ok := errors.AsType[*exec.ExitError](err); ok {
		t.Logf("Exit code: %d", eerr.ExitCode())
	}
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(out), "Identity added:") {
		t.Fail()
	}
}
