package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen"
)

type mockKey struct {
	pub  []byte
	priv []byte
}

func (m *mockKey) SSHPubkey() []byte  { return m.pub }
func (m *mockKey) SSHPrivkey() []byte { return m.priv }
func (m *mockKey) Generate()          {}

func TestVersionString(t *testing.T) {
	v := versionString()
	if !strings.Contains(v, "dev") {
		t.Errorf("Expected version string to contain 'dev', got %s", v)
	}
}

func TestOutputPEM(t *testing.T) {
	tmpDir := t.TempDir()
	a := &app{
		config: config{
			MatchString: "test",
			OutputDir:   tmpDir,
		},
	}

	key := &mockKey{
		pub:  []byte("test-pub"),
		priv: []byte("test-priv"),
	}

	if err := a.outputPEM(1*time.Second, key); err != nil {
		t.Fatalf("outputPEM returned unexpected error: %v", err)
	}

	privFile := filepath.Join(tmpDir, "test")
	pubFile := filepath.Join(tmpDir, "test.pub")

	if _, err := os.Stat(privFile); os.IsNotExist(err) {
		t.Errorf("Private key file not created")
	}
	if _, err := os.Stat(pubFile); os.IsNotExist(err) {
		t.Errorf("Public key file not created")
	}

	//nolint:gosec // G304: Path is controlled by the test via t.TempDir()
	content, _ := os.ReadFile(privFile)
	if string(content) != "test-priv" {
		t.Errorf("Unexpected private key content: %s", string(content))
	}
}

func TestOutputJSON(t *testing.T) {
	tmpDir := t.TempDir()
	a := &app{
		config: config{
			MatchString: "test",
			OutputDir:   tmpDir,
		},
	}

	key := &mockKey{
		pub:  []byte("test-pub"),
		priv: []byte("test-priv"),
	}

	if err := a.outputJSON(1*time.Second, key); err != nil {
		t.Fatalf("outputJSON returned unexpected error: %v", err)
	}

	jsonFile := filepath.Join(tmpDir, "result.json")

	if _, err := os.Stat(jsonFile); os.IsNotExist(err) {
		t.Errorf("JSON file not created")
	}

	//nolint:gosec // G304: Path is controlled by the test via t.TempDir()
	content, _ := os.ReadFile(jsonFile)
	var out OutputData
	if err := json.Unmarshal(content, &out); err != nil {
		t.Fatalf("Failed to unmarshal JSON: %v", err)
	}

	if out.PublicKey != "test-pub" || out.PrivateKey != "test-priv" || out.Metadata.FindString != "test" {
		t.Errorf("Unexpected JSON content: %+v", out)
	}
}

func TestRunKeygen(t *testing.T) {
	a := &app{
		config: config{
			Threads:          1,
			StatsLogInterval: 0,
		},
	}

	mockM := &mockMatcher{match: true}
	mockK := func() keygen.SSHKey {
		return &mockKey{pub: []byte("match"), priv: []byte("priv")}
	}

	var capturedResult keygen.SSHKey
	outputter := func(elapsed time.Duration, result keygen.SSHKey) error {
		capturedResult = result
		return nil
	}

	if err := a.runKeygen(context.Background(), mockM, mockK, outputter); err != nil {
		t.Fatalf("runKeygen returned unexpected error: %v", err)
	}

	if capturedResult == nil {
		t.Fatal("Result not captured")
	}
	if string(capturedResult.SSHPubkey()) != "match" {
		t.Errorf("Expected 'match', got %s", string(capturedResult.SSHPubkey()))
	}
}

func TestRunKeygenPropagatesOutputterError(t *testing.T) {
	a := &app{
		config: config{
			Threads:          1,
			StatsLogInterval: 0,
		},
	}

	mockM := &mockMatcher{match: true}
	mockK := func() keygen.SSHKey {
		return &mockKey{pub: []byte("match"), priv: []byte("priv")}
	}

	expectedErr := errors.New("disk full")
	outputter := func(elapsed time.Duration, result keygen.SSHKey) error {
		return expectedErr
	}

	err := a.runKeygen(context.Background(), mockM, mockK, outputter)
	if !errors.Is(err, expectedErr) {
		t.Fatalf("Expected error %v, got %v", expectedErr, err)
	}
}

func TestSanitizeFileName(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "normal word", input: "test", want: "test"},
		{name: "normal short", input: "abc", want: "abc"},
		{name: "base64 plus", input: "a+b", want: "a+b"},
		{name: "base64 slash", input: "foo/bar", want: "foo_bar"},
		{name: "parent traversal", input: "../foo", want: "__foo"},
		{name: "deep traversal", input: "../../etc/passwd", want: "____etc_passwd"},
		{name: "backslash", input: `foo\bar`, want: "foo_bar"},
		{name: "dotdot only", input: "..", want: "_"},
		{name: "dot only", input: ".", want: "key"},
		{name: "empty", input: "", want: "key"},
	}

	outDir := t.TempDir()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeFileName(tc.input)
			if got != tc.want {
				t.Errorf("sanitizeFileName(%q) = %q, want %q", tc.input, got, tc.want)
			}
			joined := filepath.Join(outDir, got)
			if filepath.Dir(joined) != filepath.Clean(outDir) {
				t.Errorf("sanitized path %q escaped OutputDir %q", joined, outDir)
			}
		})
	}
}

func TestOutputPEMSanitizesMatchString(t *testing.T) {
	parentDir := t.TempDir()
	outDir := filepath.Join(parentDir, "out")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatalf("Failed to create outDir: %v", err)
	}

	for _, matchStr := range []string{"foo/bar", "../escape"} {
		a := &app{
			config: config{
				MatchString: matchStr,
				OutputDir:   outDir,
			},
		}
		key := &mockKey{pub: []byte("pub"), priv: []byte("priv")}
		if err := a.outputPEM(time.Second, key); err != nil {
			t.Fatalf("outputPEM(%q) returned unexpected error: %v", matchStr, err)
		}

		safe := sanitizeFileName(matchStr)
		privPath := filepath.Join(outDir, safe)
		pubPath := filepath.Join(outDir, safe+".pub")
		if _, err := os.Stat(privPath); err != nil {
			t.Errorf("Expected private key at %s: %v", privPath, err)
		}
		if _, err := os.Stat(pubPath); err != nil {
			t.Errorf("Expected public key at %s: %v", pubPath, err)
		}
	}

	// Ensure nothing was written to parentDir via "../escape".
	if _, err := os.Stat(filepath.Join(parentDir, "escape")); !os.IsNotExist(err) {
		t.Errorf("File escaped OutputDir into parent directory")
	}
	if _, err := os.Stat(filepath.Join(parentDir, "escape.pub")); !os.IsNotExist(err) {
		t.Errorf("Pubkey file escaped OutputDir into parent directory")
	}
}

func TestOutputPEMError(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	a := &app{
		config: config{
			MatchString: "test",
			OutputDir:   missingDir,
		},
	}
	key := &mockKey{pub: []byte("pub"), priv: []byte("priv")}
	if err := a.outputPEM(time.Second, key); err == nil {
		t.Fatal("Expected outputPEM to return an error for non-existent OutputDir")
	}
}

func TestOutputJSONError(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "does-not-exist")
	a := &app{
		config: config{
			MatchString: "test",
			OutputDir:   missingDir,
		},
	}
	key := &mockKey{pub: []byte("pub"), priv: []byte("priv")}
	if err := a.outputJSON(time.Second, key); err == nil {
		t.Fatal("Expected outputJSON to return an error for non-existent OutputDir")
	}
}

type mockMatcher struct {
	match bool
}

func (m *mockMatcher) SetMatchString(s string)    {}
func (m *mockMatcher) Match(k keygen.SSHKey) bool { return m.match }

func TestShutdownAllLIFO(t *testing.T) {
	var order []string
	var a app
	a.addShutdownFunc(func(_ context.Context) error {
		order = append(order, "first")
		return nil
	})
	a.addShutdownFunc(func(_ context.Context) error {
		order = append(order, "second")
		return errors.New("shutdown error")
	})
	a.addShutdownFunc(func(_ context.Context) error {
		order = append(order, "third")
		return nil
	})

	a.shutdownAll()

	want := []string{"third", "second", "first"}
	if !reflect.DeepEqual(order, want) {
		t.Fatalf("shutdown order = %v, want %v", order, want)
	}
}

func TestConfigValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     config
		wantErr bool
	}{
		{
			name:    "valid default",
			cfg:     config{Threads: 4, StatsLogInterval: 2 * time.Second},
			wantErr: false,
		},
		{
			name:    "valid zero stats interval",
			cfg:     config{Threads: 1, StatsLogInterval: 0},
			wantErr: false,
		},
		{
			name:    "zero threads",
			cfg:     config{Threads: 0, StatsLogInterval: time.Second},
			wantErr: true,
		},
		{
			name:    "negative threads",
			cfg:     config{Threads: -2, StatsLogInterval: time.Second},
			wantErr: true,
		},
		{
			name:    "negative stats interval",
			cfg:     config{Threads: 1, StatsLogInterval: -time.Second},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.validate()
			if (err != nil) != tc.wantErr {
				t.Errorf("validate() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestResolveDefaultThreads(t *testing.T) {
	tests := []struct {
		name     string
		override string
		numCPU   int
		want     int
	}{
		{name: "empty", override: "", numCPU: 8, want: 8},
		{name: "valid positive", override: "4", numCPU: 8, want: 4},
		{name: "zero ignored", override: "0", numCPU: 8, want: 8},
		{name: "negative ignored", override: "-3", numCPU: 8, want: 8},
		{name: "non-numeric ignored", override: "abc", numCPU: 8, want: 8},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveDefaultThreads(tc.override, tc.numCPU); got != tc.want {
				t.Errorf("resolveDefaultThreads(%q, %d) = %d, want %d", tc.override, tc.numCPU, got, tc.want)
			}
		})
	}
}

func TestRunKeygenCanceled(t *testing.T) {
	a := &app{
		config: config{
			Threads:          2,
			StatsLogInterval: 5 * time.Millisecond,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	mockM := &mockMatcher{match: false}
	mockK := func() keygen.SSHKey {
		return &mockKey{pub: []byte("no-match"), priv: []byte("priv")}
	}

	outputCalled := false
	outputter := func(elapsed time.Duration, result keygen.SSHKey) error {
		outputCalled = true
		return nil
	}

	go func() {
		time.Sleep(15 * time.Millisecond)
		cancel()
	}()

	err := a.runKeygen(ctx, mockM, mockK, outputter)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if outputCalled {
		t.Errorf("outputter should not be called when canceled")
	}
}

func TestLevelHandler(t *testing.T) {
	var buf bytes.Buffer
	inner := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	h := &levelHandler{level: slog.LevelInfo, next: inner}
	logger := slog.New(h)

	logger.Debug("hidden debug")
	if buf.Len() != 0 {
		t.Errorf("expected debug log to be filtered, got %q", buf.String())
	}

	logger.Info("visible info")
	if !strings.Contains(buf.String(), "visible info") {
		t.Errorf("expected info log to be emitted, got %q", buf.String())
	}
}

func TestPyroscopeConfig(t *testing.T) {
	t.Run("missing PYROSCOPE_SERVER returns error", func(t *testing.T) {
		t.Setenv("PYROSCOPE_SERVER", "")
		a := &app{config: config{PyroscopeProfile: true}}

		_, err := a.pyroscopeConfig()
		if err == nil {
			t.Fatal("expected error when PYROSCOPE_SERVER is empty")
		}
		const wantMsg = "PYROSCOPE_SERVER environment variable must be set when --pyroscope-profile is enabled"
		if err.Error() != wantMsg {
			t.Errorf("error = %q, want %q", err.Error(), wantMsg)
		}
	})

	t.Run("populates server address and credentials", func(t *testing.T) {
		t.Setenv("PYROSCOPE_SERVER", "https://pyroscope.example.com")
		t.Setenv("GRAFANA_INSTANCE_ID", "12345")
		t.Setenv("TOKEN", "secret-token")

		a := &app{config: config{PyroscopeProfile: true, Debug: false}}
		cfg, err := a.pyroscopeConfig()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.ServerAddress != "https://pyroscope.example.com" {
			t.Errorf("ServerAddress = %q, want %q", cfg.ServerAddress, "https://pyroscope.example.com")
		}
		if cfg.ApplicationName != serviceName {
			t.Errorf("ApplicationName = %q, want %q", cfg.ApplicationName, serviceName)
		}
		if cfg.BasicAuthUser != "12345" {
			t.Errorf("BasicAuthUser = %q, want %q", cfg.BasicAuthUser, "12345")
		}
		if cfg.BasicAuthPassword != "secret-token" {
			t.Errorf("BasicAuthPassword = %q, want %q", cfg.BasicAuthPassword, "secret-token")
		}
		if cfg.Logger != nil {
			t.Errorf("expected nil Logger when Debug is false")
		}
	})

	t.Run("enables logger when debug is true", func(t *testing.T) {
		t.Setenv("PYROSCOPE_SERVER", "https://pyroscope.example.com")
		a := &app{config: config{PyroscopeProfile: true, Debug: true}}

		cfg, err := a.pyroscopeConfig()
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if cfg.Logger == nil {
			t.Errorf("expected non-nil Logger when Debug is true")
		}
	})
}
