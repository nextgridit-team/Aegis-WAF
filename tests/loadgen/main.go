// Command loadgen sends one of the normal speed-test request shapes at a
// local target over HTTP/1.1 keep-alive connections and prints one JSON result
// with throughput and latency percentiles. It is a test tool: it only contacts
// an address the caller names, and it never runs attack payloads.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/nextgridit-team/Aegis-WAF/internal/loadtest"
)

const (
	defaultRequests    = 16000
	defaultConcurrency = 16
	defaultWarmup      = 50
	maxRequests        = 10_000_000
	maxConcurrency     = 1024
	maxWarmup          = 1_000_000
	maxResponseBytes   = 4096
)

// options are the validated command-line settings for one measurement.
type options struct {
	addr        string
	host        string
	workload    string
	requests    int
	concurrency int
	warmup      int
	timeout     time.Duration
	expectBody  string
}

// measurement is the JSON result printed for one workload.
type measurement struct {
	Workload          string  `json:"workload"`
	Requests          int     `json:"requests"`
	Concurrency       int     `json:"concurrency"`
	Seconds           float64 `json:"seconds"`
	RequestsPerSecond float64 `json:"requests_per_second"`
	MeanMs            float64 `json:"mean_ms"`
	P50Ms             float64 `json:"p50_ms"`
	P95Ms             float64 `json:"p95_ms"`
	P99Ms             float64 `json:"p99_ms"`
}

// loadConfig is what every worker needs to send and check one request.
type loadConfig struct {
	client     *http.Client
	addr       string
	host       string
	expectBody string
}

// workerResult carries one worker's latency samples or its first error.
type workerResult struct {
	samples []float64
	err     error
}

func parseOptions(args []string) (options, error) {
	var opts options
	flags := flag.NewFlagSet("aegis-loadgen", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.StringVar(&opts.addr, "addr", "", "host:port to connect to (required)")
	flags.StringVar(&opts.host, "host", loadtest.Host, "Host header to send")
	flags.StringVar(&opts.workload, "workload", "", "request shape: tiny_get, page_get, login_form or json_order (required)")
	flags.IntVar(&opts.requests, "requests", defaultRequests, "total requests to send")
	flags.IntVar(&opts.concurrency, "concurrency", defaultConcurrency, "concurrent keep-alive workers")
	flags.IntVar(&opts.warmup, "warmup", defaultWarmup, "sequential warm-up requests before timing")
	flags.DurationVar(&opts.timeout, "timeout", 10*time.Second, "per-request timeout")
	flags.StringVar(&opts.expectBody, "expect-body", "container verified upstream", "exact response body to require, empty to skip")
	if err := flags.Parse(args); err != nil {
		return options{}, fmt.Errorf("parse flags: %w", err)
	}
	if err := opts.validate(); err != nil {
		return options{}, err
	}
	return opts, nil
}

// validate refuses missing or out-of-range option values at the boundary.
func (o options) validate() error {
	if err := o.validateTarget(); err != nil {
		return err
	}
	return o.validateLimits()
}

// validateTarget checks the destination and workload options.
func (o options) validateTarget() error {
	if o.addr == "" {
		return errors.New("-addr is required")
	}
	if o.host == "" {
		return errors.New("-host must not be empty")
	}
	if _, ok := loadtest.ByName(o.workload); !ok {
		return fmt.Errorf("-workload %q is not one of tiny_get, page_get, login_form, json_order", o.workload)
	}
	return nil
}

// validateLimits checks the numeric bounds of the run.
func (o options) validateLimits() error {
	if o.requests < 1 || o.requests > maxRequests {
		return fmt.Errorf("-requests must be between 1 and %d", maxRequests)
	}
	if o.concurrency < 1 || o.concurrency > maxConcurrency {
		return fmt.Errorf("-concurrency must be between 1 and %d", maxConcurrency)
	}
	if o.warmup < 0 || o.warmup > maxWarmup {
		return fmt.Errorf("-warmup must be between 0 and %d", maxWarmup)
	}
	if o.timeout <= 0 {
		return errors.New("-timeout must be positive")
	}
	return nil
}

// newClient builds a keep-alive HTTP/1.1 client bounded by concurrency and a
// per-request timeout.
func newClient(opts options) *http.Client {
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: opts.timeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          opts.concurrency,
		MaxIdleConnsPerHost:   opts.concurrency,
		MaxConnsPerHost:       opts.concurrency,
		IdleConnTimeout:       30 * time.Second,
		DisableCompression:    true,
		TLSHandshakeTimeout:   opts.timeout,
		ResponseHeaderTimeout: opts.timeout,
		ExpectContinueTimeout: opts.timeout,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   opts.timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// doRequest sends one request and returns its wall-clock latency in milliseconds.
func doRequest(ctx context.Context, cfg loadConfig, spec loadtest.Request) (float64, error) {
	request, err := loadtest.NewRequest(ctx, spec)
	if err != nil {
		return 0, fmt.Errorf("build %s request: %w", spec.Name, err)
	}
	request.URL.Host = cfg.addr
	request.Host = cfg.host
	start := time.Now()
	response, err := cfg.client.Do(request)
	if err != nil {
		return 0, fmt.Errorf("%s request: %w", spec.Name, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes))
	closeErr := response.Body.Close()
	elapsed := time.Since(start).Seconds() * 1000
	if readErr != nil {
		return 0, fmt.Errorf("%s response body: %w", spec.Name, readErr)
	}
	if closeErr != nil {
		return 0, fmt.Errorf("%s response close: %w", spec.Name, closeErr)
	}
	if response.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%s returned status %d", spec.Name, response.StatusCode)
	}
	if cfg.expectBody != "" && string(body) != cfg.expectBody {
		return 0, fmt.Errorf("%s returned an unexpected response body", spec.Name)
	}
	return elapsed, nil
}

// worker sends count requests sequentially and collects their latencies.
func worker(ctx context.Context, cfg loadConfig, spec loadtest.Request, count int) ([]float64, error) {
	samples := make([]float64, 0, count)
	for i := 0; i < count; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		value, err := doRequest(ctx, cfg, spec)
		if err != nil {
			return nil, err
		}
		samples = append(samples, value)
	}
	return samples, nil
}

// warmUp primes one connection and the snapshot code on the target.
func warmUp(cfg loadConfig, spec loadtest.Request, count int) error {
	ctx := context.Background()
	for i := 0; i < count; i++ {
		if _, err := doRequest(ctx, cfg, spec); err != nil {
			return fmt.Errorf("warm-up: %w", err)
		}
	}
	return nil
}

// splitCounts distributes total requests across workers with a bounded loop.
func splitCounts(total, workers int) []int {
	counts := make([]int, workers)
	for i := range counts {
		counts[i] = total / workers
	}
	for i := 0; i < total%workers; i++ {
		counts[i]++
	}
	return counts
}

// collect runs the concurrent workers, stops on the first error and returns
// every latency sample.
func collect(cfg loadConfig, spec loadtest.Request, counts []int) ([]float64, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	results := make(chan workerResult, len(counts))
	var wait sync.WaitGroup
	for _, count := range counts {
		wait.Add(1)
		go func(count int) {
			defer wait.Done()
			samples, err := worker(ctx, cfg, spec, count)
			if err != nil {
				cancel()
			}
			results <- workerResult{samples: samples, err: err}
		}(count)
	}
	wait.Wait()
	close(results)
	var firstErr error
	samples := make([]float64, 0, len(counts)*counts[0])
	for result := range results {
		if result.err != nil && firstErr == nil && !errors.Is(result.err, context.Canceled) {
			firstErr = result.err
		}
		samples = append(samples, result.samples...)
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return samples, nil
}

// percentile returns the nearest-rank percentile from sorted ascending values.
func percentile(sorted []float64, fraction float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	index := int(math.Ceil(float64(len(sorted))*fraction)) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(sorted) {
		index = len(sorted) - 1
	}
	return sorted[index]
}

// round keeps the report readable without changing the comparison.
func round(value float64, places int) float64 {
	scale := math.Pow10(places)
	return math.Round(value*scale) / scale
}

// summarise turns latency samples into the JSON measurement record.
func summarise(opts options, seconds float64, samples []float64) measurement {
	sort.Float64s(samples)
	total := 0.0
	for _, value := range samples {
		total += value
	}
	mean := 0.0
	if len(samples) > 0 {
		mean = total / float64(len(samples))
	}
	rate := 0.0
	if seconds > 0 {
		rate = float64(len(samples)) / seconds
	}
	return measurement{
		Workload:          opts.workload,
		Requests:          len(samples),
		Concurrency:       opts.concurrency,
		Seconds:           round(seconds, 3),
		RequestsPerSecond: round(rate, 1),
		MeanMs:            round(mean, 3),
		P50Ms:             round(percentile(samples, 0.50), 3),
		P95Ms:             round(percentile(samples, 0.95), 3),
		P99Ms:             round(percentile(samples, 0.99), 3),
	}
}

// run measures one workload and returns the result or an error.
func run(opts options) (measurement, error) {
	spec, ok := loadtest.ByName(opts.workload)
	if !ok {
		return measurement{}, fmt.Errorf("unknown workload %q", opts.workload)
	}
	cfg := loadConfig{client: newClient(opts), addr: opts.addr, host: opts.host, expectBody: opts.expectBody}
	if err := warmUp(cfg, spec, opts.warmup); err != nil {
		return measurement{}, err
	}
	start := time.Now()
	samples, err := collect(cfg, spec, splitCounts(opts.requests, opts.concurrency))
	seconds := time.Since(start).Seconds()
	if err != nil {
		return measurement{}, err
	}
	return summarise(opts, seconds, samples), nil
}

func main() {
	logger := log.New(os.Stderr, "aegis-loadgen: ", 0)
	opts, err := parseOptions(os.Args[1:])
	if err != nil {
		logger.Printf("%v", err)
		os.Exit(2)
	}
	result, err := run(opts)
	if err != nil {
		logger.Printf("%v", err)
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		logger.Printf("write result: %v", err)
		os.Exit(1)
	}
}
