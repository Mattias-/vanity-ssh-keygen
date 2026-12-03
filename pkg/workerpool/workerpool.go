package workerpool

import (
	"context"
	"log/slog"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

type Worker[R any] interface {
	Run(context.Context)
	Count() int64
	SetResultChan(R)
}

type WorkerPool[R any] struct {
	Workers []Worker[R]
	Results R
	start   atomic.Pointer[time.Time]

	startOnce sync.Once
	wg        sync.WaitGroup

	regMu         sync.Mutex
	regRegistered bool
	reg           metric.Registration
}

type WorkerPoolStats struct {
	Workers int
	Count   int64
	Elapsed time.Duration
}

func (wps WorkerPoolStats) Log() {
	var kKeysPerSec float64
	if sec := wps.Elapsed.Seconds(); sec > 0 {
		kKeysPerSec = math.Round(float64(wps.Count)/sec) / 1000
	}
	slog.Info("Tested keys",
		slog.Duration("time", wps.Elapsed.Truncate(time.Millisecond)),
		slog.Int64("tested", wps.Count),
		// kKeys/s, rounded to 3 decimals
		slog.Float64("kKeys/s", kKeysPerSec),
	)
}

func (wp *WorkerPool[R]) Start(ctx context.Context) {
	wp.startOnce.Do(func() {
		wp.RegisterCounter()
		now := time.Now()
		wp.start.Store(&now)
		for _, w := range wp.Workers {
			w.SetResultChan(wp.Results)
			wp.wg.Add(1)
			go func(w Worker[R]) {
				defer wp.wg.Done()
				w.Run(ctx)
			}(w)
		}
	})
}

func (wp *WorkerPool[R]) Wait() {
	wp.wg.Wait()
	wp.unregisterCounter()
}

func (wp *WorkerPool[R]) RegisterCounter() {
	wp.regMu.Lock()
	defer wp.regMu.Unlock()
	if wp.regRegistered {
		return
	}
	meter := otel.Meter("keygen")
	counter, err := meter.Int64ObservableCounter(
		"keys.generated",
		metric.WithDescription("Keys generated"),
		metric.WithUnit("{keys}"),
	)
	if err != nil {
		slog.Warn("failed to initialize instrument", "error", err)
		return
	}
	reg, err := meter.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		var sum int64
		for _, w := range wp.Workers {
			sum += w.Count()
		}
		o.ObserveInt64(counter, sum)
		return nil
	}, counter)
	if err != nil {
		slog.Warn("failed to register callback", "error", err)
		return
	}
	wp.reg = reg
	wp.regRegistered = true
}

func (wp *WorkerPool[R]) unregisterCounter() {
	wp.regMu.Lock()
	reg := wp.reg
	wp.reg = nil
	wp.regMu.Unlock()
	if reg != nil {
		if err := reg.Unregister(); err != nil {
			slog.Warn("failed to unregister counter callback", "error", err)
		}
	}
}

func (wp *WorkerPool[R]) GetStats() *WorkerPoolStats {
	var sum int64
	for _, w := range wp.Workers {
		sum += w.Count()
	}
	var elapsed time.Duration
	if start := wp.start.Load(); start != nil {
		elapsed = time.Since(*start)
	}
	return &WorkerPoolStats{
		Workers: len(wp.Workers),
		Count:   sum,
		Elapsed: elapsed,
	}
}
