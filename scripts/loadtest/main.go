// Command loadtest is a small HTTP load generator for benchmarking a
// boringproxy server through its public HTTPS endpoint.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

var latencyBuckets = []time.Duration{
	1 * time.Millisecond,
	5 * time.Millisecond,
	10 * time.Millisecond,
	25 * time.Millisecond,
	50 * time.Millisecond,
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
}

func main() {
	url := flag.String("url", "", "target URL")
	method := flag.String("method", "GET", "HTTP method")
	duration := flag.Duration("duration", 10*time.Second, "load duration")
	concurrency := flag.Int("concurrency", 100, "concurrent request workers")
	timeout := flag.Duration("timeout", 10*time.Second, "per-request timeout")
	insecure := flag.Bool("insecure", false, "skip TLS certificate verification")
	flag.Parse()

	if *url == "" {
		fmt.Println("usage: loadtest -url https://example.com/ [-duration 10s] [-concurrency 100]")
		return
	}

	tr := &http.Transport{
		MaxIdleConns:        *concurrency * 2,
		MaxIdleConnsPerHost: *concurrency * 2,
		MaxConnsPerHost:     0,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
		ForceAttemptHTTP2:   true,
	}
	if *insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   *timeout,
	}

	deadline := time.Now().Add(*duration)
	var total, errs, non2xx atomic.Uint64
	buckets := make([]atomic.Uint64, len(latencyBuckets)+1)

	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < *concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(deadline) {
				req, err := http.NewRequest(*method, *url, nil)
				if err != nil {
					errs.Add(1)
					continue
				}
				reqStart := time.Now()
				resp, err := client.Do(req)
				if err != nil {
					errs.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
				resp.Body.Close()
				elapsed := time.Since(reqStart)
				total.Add(1)
				if resp.StatusCode < 200 || resp.StatusCode >= 300 {
					non2xx.Add(1)
				}
				idx := len(latencyBuckets)
				for j, boundary := range latencyBuckets {
					if elapsed <= boundary {
						idx = j
						break
					}
				}
				buckets[idx].Add(1)
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	count := total.Load()
	rps := float64(count) / elapsed.Seconds()
	fmt.Printf("duration: %s\n", elapsed.Round(time.Millisecond))
	fmt.Printf("requests: %d\n", count)
	fmt.Printf("rps: %.1f\n", rps)
	fmt.Printf("errors: %d\n", errs.Load())
	fmt.Printf("non-2xx: %d\n", non2xx.Load())
	fmt.Println("latency distribution:")
	for i, boundary := range latencyBuckets {
		fmt.Printf("  <= %-9s %d\n", boundary, buckets[i].Load())
	}
	fmt.Printf("  >  %-9s %d\n", latencyBuckets[len(latencyBuckets)-1], buckets[len(latencyBuckets)].Load())
}
