package main

import (
	"context"
	cryptomldsa "crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/alecthomas/kong"
	"github.com/google/uuid"
	"github.com/grafana/pyroscope-go"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"

	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen/ed25519"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen/mldsa"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen/mldsa44ed25519"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/keygen/rsa"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/matcher"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/matcher/ignorecase"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/matcher/ignorecaseed25519"
	"github.com/Mattias-/vanity-ssh-keygen/pkg/workerpool"
)

const (
	serviceName = "vanity-ssh-keygen"
)

var (
	version    = "dev"
	instanceID = uuid.NewString()
)

type Metadata struct {
	FindString string `json:"findstring"`
	Time       int64  `json:"time"`
}

type OutputData struct {
	PublicKey  string   `json:"public_key"`
	PrivateKey string   `json:"private_key"` //nolint:gosec // The program is designed to generate private keys.
	Metadata   Metadata `json:"metadata"`
}

type config struct {
	Version          kong.VersionFlag `help:"Print version and exit"`
	Debug            bool             `help:"Enable debug logging" default:"false"`
	MatchString      string           `arg:""`
	Matcher          string           `help:"Matcher used to find a vanity SSH key. One of: ${matchers}" default:"${default_matcher}" enum:"${matchers}"`
	KeyType          string           `short:"t" help:"Key type to generate. One of: ${keytypes}" enum:"${keytypes}" default:"${default_keytype}"`
	Threads          int              `short:"j" help:"Execution threads. Defaults to the number of logical CPU cores" default:"${default_threads}"`
	Profile          bool             `help:"Profile the process. Write pprof CPU profile to ./pprof" default:"false"`
	PyroscopeProfile bool             `help:"Profile the process and upload data to Pyroscope" default:"false"`
	Metrics          bool             `help:"Enable OpenTelemetry metrics export." default:"false"`
	OtelLogs         bool             `help:"Enable otel logs." default:"false"`
	Output           string           `short:"o" help:"Output format. One of: pem-files|json-file." enum:"pem-files,json-file" default:"pem-files"`
	OutputDir        string           `help:"Output directory." default:"./" type:"existingdir"`
	StatsLogInterval time.Duration    `help:"Statistics will be printed at this interval, set to 0 to disable" default:"2s"`
}

func (c *config) validate() error {
	if c.Threads <= 0 {
		return fmt.Errorf("threads must be greater than 0, got %d", c.Threads)
	}
	if c.StatsLogInterval < 0 {
		return fmt.Errorf("stats-log-interval must be non-negative, got %s", c.StatsLogInterval)
	}
	if err := matcher.ValidateMatchString(c.MatchString); err != nil {
		return err
	}
	if c.Matcher == "ignorecase-ed25519" && c.KeyType != "ed25519" {
		return fmt.Errorf("matcher %q is only compatible with key type %q, got %q", c.Matcher, "ed25519", c.KeyType)
	}
	return nil
}

func resolveDefaultThreads(override string, numCPU int) int {
	if override != "" {
		if parsed, err := strconv.Atoi(override); err == nil && parsed > 0 {
			return parsed
		}
	}
	return numCPU
}

type levelHandler struct {
	level slog.Leveler
	next  slog.Handler
}

func (h *levelHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= h.level.Level() && h.next.Enabled(ctx, level)
}

func (h *levelHandler) Handle(ctx context.Context, r slog.Record) error {
	return h.next.Handle(ctx, r)
}

func (h *levelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &levelHandler{level: h.level, next: h.next.WithAttrs(attrs)}
}

func (h *levelHandler) WithGroup(name string) slog.Handler {
	return &levelHandler{level: h.level, next: h.next.WithGroup(name)}
}

type app struct {
	config        config
	shutdownFuncs []func(context.Context) error
}

type resultSink = func(elapsed time.Duration, result keygen.SSHKey) error

func (a *app) shutdownAll() {
	slog.Debug("Shutting down", "funcs", len(a.shutdownFuncs))

	// Call shutdown functions in reverse (LIFO) order with a new context with timeout.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	for _, v := range slices.Backward(a.shutdownFuncs) {
		err = errors.Join(err, v(shutdownCtx))
	}
	if err != nil {
		slog.Error("Error shutting down", "error", err)
		// Not critical so still exit with code 0.
	}
}

func (a *app) addShutdownFunc(fn func(context.Context) error) {
	a.shutdownFuncs = append(a.shutdownFuncs, fn)
}

func (a *app) pyroscopeConfig() (pyroscope.Config, error) {
	serverAddress := os.Getenv("PYROSCOPE_SERVER")
	if serverAddress == "" {
		return pyroscope.Config{}, errors.New("PYROSCOPE_SERVER environment variable must be set when --pyroscope-profile is enabled")
	}

	var logger pyroscope.Logger
	if a.config.Debug {
		logger = pyroscope.StandardLogger
	}

	return pyroscope.Config{
		Logger:            logger,
		ApplicationName:   serviceName,
		ServerAddress:     serverAddress,
		BasicAuthUser:     os.Getenv("GRAFANA_INSTANCE_ID"),
		BasicAuthPassword: os.Getenv("TOKEN"),
		Tags: map[string]string{
			"instanceID":         instanceID,
			"platform":           fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
			"cpus":               fmt.Sprintf("%d", runtime.NumCPU()),
			"service_git_ref":    fmt.Sprintf("v%s", version),
			"service_repository": "https://github.com/Mattias-/vanity-ssh-keygen",
		},
	}, nil
}

func main() {
	os.Exit(run())
}

func run() int {
	matcher.RegisterMatcher("ignorecase", func() matcher.Matcher { return ignorecase.New() })
	matcher.RegisterMatcher("ignorecase-ed25519", func() matcher.Matcher { return ignorecaseed25519.New() })
	keygen.RegisterKeygen("ed25519", func() keygen.SSHKey { return ed25519.New() })
	keygen.RegisterKeygen("rsa-2048", func() keygen.SSHKey { return rsa.New(2048) })
	keygen.RegisterKeygen("rsa-4096", func() keygen.SSHKey { return rsa.New(4096) })
	keygen.RegisterKeygen("mldsa-44", func() keygen.SSHKey { return mldsa.New(cryptomldsa.MLDSA44()) })
	keygen.RegisterKeygen("mldsa-65", func() keygen.SSHKey { return mldsa.New(cryptomldsa.MLDSA65()) })
	keygen.RegisterKeygen("mldsa-87", func() keygen.SSHKey { return mldsa.New(cryptomldsa.MLDSA87()) })
	keygen.RegisterKeygen("mldsa44-ed25519", func() keygen.SSHKey { return mldsa44ed25519.New() })

	defaultThreads := resolveDefaultThreads(os.Getenv("OVERRIDE_DEFAULT_THREADS"), runtime.NumCPU())
	var a app
	_ = kong.Parse(&a.config, kong.Vars{
		"version":         versionString(),
		"default_threads": fmt.Sprintf("%d", defaultThreads),
		"keytypes":        strings.Join(keygen.Names(), ","),
		"default_keytype": keygen.Names()[0],
		"matchers":        strings.Join(matcher.Names(), ","),
		"default_matcher": matcher.Names()[0],
	})
	defer a.shutdownAll()

	logLevel := slog.LevelInfo
	if a.config.Debug {
		logLevel = slog.LevelDebug
	}
	stderrHandler := slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{
		Level: logLevel,
	})
	slog.SetDefault(slog.New(stderrHandler))

	if err := a.config.validate(); err != nil {
		slog.Error("Invalid configuration", "error", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)

	a.addShutdownFunc(func(_ context.Context) error {
		slog.Debug("Stopping signal handler")
		stop()
		return nil
	})

	var otelRes *resource.Resource
	if a.config.OtelLogs || a.config.Metrics {
		otelRes = resource.NewWithAttributes(semconv.SchemaURL,
			semconv.ServiceName(serviceName),
			semconv.ServiceVersion(version),
			semconv.ServiceInstanceID(instanceID),
		)
	}

	if a.config.OtelLogs {
		exporter, err := otlploghttp.New(ctx)
		if err != nil {
			slog.Error("Could not create log exporter", "error", err)
			return 1
		}
		provider := log.NewLoggerProvider(
			log.WithProcessor(
				log.NewBatchProcessor(exporter),
			),
			log.WithResource(otelRes),
		)
		otel.SetLoggerProvider(provider)
		otelHandler := &levelHandler{
			level: logLevel,
			next: otelslog.NewHandler(serviceName,
				otelslog.WithLoggerProvider(provider),
			),
		}
		slog.SetDefault(slog.New(slog.NewMultiHandler(stderrHandler, otelHandler)))

		a.addShutdownFunc(func(ctx context.Context) error {
			slog.Debug("Shutting down logger provider")
			if err := provider.Shutdown(ctx); err != nil {
				return fmt.Errorf("failed to stop logger provider: %w", err)
			}
			return nil
		})
	}

	if a.config.Metrics {
		exporter, err := otlpmetrichttp.New(ctx)
		if err != nil {
			slog.Error("Could not create metric exporter", "error", err)
			return 1
		}
		provider := metric.NewMeterProvider(
			metric.WithReader(metric.NewPeriodicReader(exporter)),
			metric.WithResource(otelRes),
		)
		otel.SetMeterProvider(provider)

		a.addShutdownFunc(func(ctx context.Context) error {
			slog.Debug("Shutting down metric provider")
			if err := provider.Shutdown(ctx); err != nil {
				return fmt.Errorf("failed to stop metric provider: %w", err)
			}
			return nil
		})
	}

	if a.config.Profile {
		f, err := os.Create("./pprof")
		if err != nil {
			slog.Error("Could not create profile file", "error", err)
			return 1
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			_ = f.Close()
			slog.Error("Could not start profiling", "error", err)
			return 1
		}

		a.addShutdownFunc(func(_ context.Context) error {
			slog.Debug("Stopping CPU profile")
			pprof.StopCPUProfile()
			if err := f.Close(); err != nil {
				return fmt.Errorf("failed to close profile file: %w", err)
			}
			return nil
		})
	}

	if a.config.PyroscopeProfile {
		cfg, err := a.pyroscopeConfig()
		if err != nil {
			slog.Error(err.Error())
			return 1
		}
		profiler, err := pyroscope.Start(cfg)
		if err != nil {
			slog.Error("Could not start profiling", "error", err)
			return 1
		}

		a.addShutdownFunc(func(_ context.Context) error {
			slog.Debug("Stopping profiler")
			return profiler.Stop()
		})
	}

	m, ok := matcher.Get(a.config.Matcher)
	if !ok {
		slog.Error("Invalid matcher")
		return 1
	}
	m.SetMatchString(a.config.MatchString)
	k, ok := keygen.Get(a.config.KeyType)
	if !ok {
		slog.Error("Invalid key type")
		return 1
	}

	var outputter resultSink
	switch a.config.Output {
	case "pem-files":
		outputter = a.outputPEM
	case "json-file":
		outputter = a.outputJSON
	default:
		slog.Error("Invalid output format", "output", a.config.Output)
		return 1
	}

	if err := a.runKeygen(ctx, m, k, outputter); err != nil {
		return 1
	}
	return 0
}

func (a *app) runKeygen(ctx context.Context, matcher matcher.Matcher, kg keygen.Keygen, outputter resultSink) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	results := make(chan keygen.SSHKey)
	wp := workerpool.WorkerPool[chan keygen.SSHKey]{
		Workers: make([]workerpool.Worker[chan keygen.SSHKey], 0, a.config.Threads),
		Results: results,
	}
	for range a.config.Threads {
		wp.Workers = append(wp.Workers, &keygen.Worker{
			Matchfunc: matcher.Match,
			Keyfunc:   kg,
		})
	}

	wp.Start(runCtx)

	var statsWG sync.WaitGroup
	if a.config.StatsLogInterval > 0 {
		ticker := time.NewTicker(a.config.StatsLogInterval)
		statsWG.Go(func() {
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					wp.GetStats().Log()
				case <-runCtx.Done():
					return
				}
			}
		})
	}

	select {
	case result := <-results:
		cancel()
		wp.Wait()
		statsWG.Wait()
		wps := wp.GetStats()
		wps.Log()
		return outputter(wps.Elapsed, result)
	case <-ctx.Done():
		slog.Info("Cancellation received, exiting...")
		cancel()
		wp.Wait()
		statsWG.Wait()
		return ctx.Err()
	}
}

func sanitizeFileName(name string) string {
	replacer := strings.NewReplacer("/", "_", "\\", "_", "\x00", "_")
	safe := replacer.Replace(name)
	safe = strings.ReplaceAll(safe, "..", "_")
	if safe == "" || safe == "." {
		return "key"
	}
	return safe
}

func writeSecretFile(path string, data []byte) (retErr error) {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vanity-ssh-keygen-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if retErr != nil {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func (a *app) outputPEM(elapsed time.Duration, result keygen.SSHKey) error {
	privK := result.SSHPrivkey()
	pubK := result.SSHPubkey()
	slog.Info("Found matching public key", "pubkey", string(pubK))

	baseName := sanitizeFileName(a.config.MatchString)
	privkeyFileName := filepath.Join(a.config.OutputDir, baseName)
	pubkeyFileName := filepath.Join(a.config.OutputDir, baseName+".pub")
	if err := writeSecretFile(privkeyFileName, privK); err != nil {
		slog.Error("Could not write private key file", "error", err)
		return fmt.Errorf("write private key file: %w", err)
	}
	if err := writeSecretFile(pubkeyFileName, pubK); err != nil {
		slog.Error("Could not write public key file", "error", err)
		return fmt.Errorf("write public key file: %w", err)
	}
	slog.Info("Result keypair stored",
		"privkey_file", privkeyFileName,
		"pubkey_file", pubkeyFileName,
		slog.Duration("elapsed", elapsed),
	)
	return nil
}

func (a *app) outputJSON(elapsed time.Duration, result keygen.SSHKey) error {
	privK := result.SSHPrivkey()
	pubK := result.SSHPubkey()
	slog.Info("Found matching public key", "pubkey", string(pubK))

	//nolint:gosec // The program is designed to generate private keys.
	file, err := json.MarshalIndent(OutputData{
		PublicKey:  string(pubK),
		PrivateKey: string(privK),
		Metadata: Metadata{
			FindString: a.config.MatchString,
			Time:       int64(elapsed / time.Second),
		},
	}, "", " ")
	if err != nil {
		slog.Error("Could not marshal result to JSON", "error", err)
		return fmt.Errorf("marshal result to JSON: %w", err)
	}
	jsonFileName := filepath.Join(a.config.OutputDir, "result.json")
	if err := writeSecretFile(jsonFileName, file); err != nil {
		slog.Error("Could not write result JSON file", "error", err)
		return fmt.Errorf("write result JSON file: %w", err)
	}
	slog.Info("Result keypair stored", "json_file", jsonFileName)
	return nil
}

func versionString() string {
	commit := "none"
	date := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, kv := range info.Settings {
			switch kv.Key {
			case "vcs.revision":
				commit = kv.Value
			case "vcs.time":
				date = kv.Value
			}
		}
	}

	return fmt.Sprintf("%s commit:%s date:%s goVersion:%s platform:%s/%s",
		version,
		commit,
		date,
		runtime.Version(),
		runtime.GOOS,
		runtime.GOARCH,
	)
}
