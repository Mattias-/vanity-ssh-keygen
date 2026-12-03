package workerpool

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

type mockWorker struct {
	count      atomic.Int64
	countCalls atomic.Int64
	runs       atomic.Int64
	resultChan chan int
	loop       bool
	done       chan struct{}
}

func (m *mockWorker) Run(ctx context.Context) {
	m.runs.Add(1)
	if m.done != nil {
		defer close(m.done)
	}
	if m.loop {
		for {
			select {
			case <-ctx.Done():
				return
			default:
				m.count.Add(1)
			}
		}
	}
	m.count.Add(1)
	if m.resultChan != nil {
		m.resultChan <- 1
	}
}

func (m *mockWorker) Count() int64 {
	m.countCalls.Add(1)
	return m.count.Load()
}

func (m *mockWorker) SetResultChan(c chan int) {
	m.resultChan = c
}

func TestWorkerPool(t *testing.T) {
	resChan := make(chan int, 1)
	w := &mockWorker{}
	wp := &WorkerPool[chan int]{
		Workers: []Worker[chan int]{w},
		Results: resChan,
	}

	wp.Start(context.Background())
	defer wp.Wait()

	select {
	case <-resChan:
		// success
	case <-time.After(1 * time.Second):
		t.Fatal("Timeout waiting for worker to run")
	}

	stats := wp.GetStats()
	if stats.Workers != 1 {
		t.Errorf("Expected 1 worker, got %d", stats.Workers)
	}
	if stats.Count != 1 {
		t.Errorf("Expected count 1, got %d", stats.Count)
	}

	stats.Log()
}

func TestWorkerPoolGetStatsBeforeStart(t *testing.T) {
	w := &mockWorker{}
	wp := &WorkerPool[chan int]{
		Workers: []Worker[chan int]{w},
		Results: make(chan int, 1),
	}

	stats := wp.GetStats()
	if stats.Elapsed != 0 {
		t.Errorf("Expected Elapsed 0 before Start, got %v", stats.Elapsed)
	}
	if stats.Count != 0 {
		t.Errorf("Expected Count 0 before Start, got %d", stats.Count)
	}
	// Should not divide by zero or panic when Elapsed == 0
	stats.Log()
}

func TestWorkerPoolConcurrentGetStats(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	workers := make([]*mockWorker, 4)
	poolWorkers := make([]Worker[chan int], len(workers))
	for i := range workers {
		workers[i] = &mockWorker{loop: true, done: make(chan struct{})}
		poolWorkers[i] = workers[i]
	}

	wp := &WorkerPool[chan int]{
		Workers: poolWorkers,
		Results: make(chan int, 1),
	}

	var wg sync.WaitGroup
	// Poll GetStats concurrently with Start and while workers are running
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				default:
					stats := wp.GetStats()
					if stats.Workers != len(workers) {
						t.Errorf("Expected %d workers, got %d", len(workers), stats.Workers)
					}
					if stats.Elapsed < 0 {
						t.Errorf("Expected non-negative Elapsed, got %v", stats.Elapsed)
					}
				}
			}
		}()
	}

	wp.Start(ctx)

	deadline := time.After(2 * time.Second)
	for wp.GetStats().Count < 1000 {
		select {
		case <-deadline:
			t.Fatal("Timeout waiting for workers to increment count")
		default:
		}
	}

	cancel()
	wg.Wait()
	wp.Wait()
	for _, w := range workers {
		select {
		case <-w.done:
		default:
			t.Fatal("Expected worker to have exited before Wait returned")
		}
	}
}

func TestWorkerPoolStartCancelWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	const numWorkers = 4
	workers := make([]*mockWorker, numWorkers)
	poolWorkers := make([]Worker[chan int], numWorkers)
	for i := range workers {
		workers[i] = &mockWorker{loop: true, done: make(chan struct{})}
		poolWorkers[i] = workers[i]
	}

	wp := &WorkerPool[chan int]{
		Workers: poolWorkers,
		Results: make(chan int, 1),
	}

	wp.Start(ctx)

	deadline := time.After(2 * time.Second)
	for wp.GetStats().Count < 100 {
		select {
		case <-deadline:
			cancel()
			t.Fatal("Timeout waiting for workers to start")
		default:
		}
	}

	cancel()
	wp.Wait()

	for i, w := range workers {
		select {
		case <-w.done:
		default:
			t.Fatalf("Worker %d had not exited when Wait returned", i)
		}
	}

	// Calling Wait a second time should be a safe no-op.
	wp.Wait()
}

func TestWorkerPoolDoubleStart(t *testing.T) {
	const numWorkers = 3
	workers := make([]*mockWorker, numWorkers)
	poolWorkers := make([]Worker[chan int], numWorkers)
	for i := range workers {
		workers[i] = &mockWorker{}
		poolWorkers[i] = workers[i]
	}

	wp := &WorkerPool[chan int]{
		Workers: poolWorkers,
		Results: make(chan int, numWorkers*2),
	}

	ctx := context.Background()
	wp.Start(ctx)
	wp.Start(ctx)
	wp.Wait()

	for i, w := range workers {
		if got := w.runs.Load(); got != 1 {
			t.Errorf("Worker %d Run called %d times, want 1", i, got)
		}
	}
}

func findKeysGeneratedSum(rm metricdata.ResourceMetrics) (int64, bool) {
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "keys.generated" {
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok && len(sum.DataPoints) > 0 {
					return sum.DataPoints[0].Value, true
				}
			}
		}
	}
	return 0, false
}

func TestWorkerPoolOTelCounter(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	prev := otel.GetMeterProvider()
	otel.SetMeterProvider(mp)
	defer func() {
		otel.SetMeterProvider(prev)
		_ = mp.Shutdown(context.Background())
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	w1 := &mockWorker{loop: true, done: make(chan struct{})}
	w2 := &mockWorker{loop: true, done: make(chan struct{})}
	wp := &WorkerPool[chan int]{
		Workers: []Worker[chan int]{w1, w2},
		Results: make(chan int, 1),
	}

	// Call RegisterCounter explicitly before Start to verify no double registration.
	wp.RegisterCounter()
	wp.Start(ctx)

	deadline := time.After(2 * time.Second)
	for w1.count.Load() == 0 || w2.count.Load() == 0 {
		select {
		case <-deadline:
			t.Fatal("Timeout waiting for workers to increment count")
		default:
		}
	}

	// Reset countCalls before collecting to verify the callback runs exactly once.
	w1.countCalls.Store(0)
	w2.countCalls.Store(0)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	val, found := findKeysGeneratedSum(rm)
	if !found {
		t.Fatal("Expected keys.generated metric to be reported before Wait")
	}
	if val <= 0 {
		t.Errorf("Expected positive keys.generated value, got %d", val)
	}
	if got := w1.countCalls.Load(); got != 1 {
		t.Errorf("Expected w1.Count() to be called once by callback, got %d", got)
	}
	if got := w2.countCalls.Load(); got != 1 {
		t.Errorf("Expected w2.Count() to be called once by callback, got %d", got)
	}

	// Stop workers and unregister callback via Wait.
	cancel()
	wp.Wait()

	// Bump counts after Wait and collect again; callback must not run anymore.
	w1.countCalls.Store(0)
	w2.countCalls.Store(0)
	w1.count.Add(500)
	w2.count.Add(500)

	var rmAfter metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rmAfter); err != nil {
		t.Fatalf("Collect after Wait failed: %v", err)
	}

	if got := w1.countCalls.Load(); got != 0 {
		t.Errorf("Expected w1.Count() not to be called after Wait, got %d calls", got)
	}
	if got := w2.countCalls.Load(); got != 0 {
		t.Errorf("Expected w2.Count() not to be called after Wait, got %d calls", got)
	}
	if valAfter, foundAfter := findKeysGeneratedSum(rmAfter); foundAfter {
		t.Errorf("Expected keys.generated not to be reported after Wait, got %d", valAfter)
	}
}
