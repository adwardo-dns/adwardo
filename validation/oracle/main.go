// The reference side of the differential tests. Build through the pinned
// AdGuard Home module with a Go overlay. This program never runs a DNS server.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/golibs/container"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/miekg/dns"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func queries(visit func(*urlfilter.DNSRequest)) {
	f := must(os.Open(os.Getenv("RF_QUERIES")))
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), "\t")
		if len(parts) > 5 {
			panic("expected at most five query fields")
		}
		var q [5]string
		copy(q[:], parts)
		if q[1] == "" {
			q[1] = "A"
		}
		typ, ok := dns.StringToType[strings.ToUpper(q[1])]
		if !ok {
			panic(q[1])
		}
		var ip netip.Addr
		if q[2] != "" {
			ip = must(netip.ParseAddr(q[2]))
		}
		var tags []string
		if q[4] != "" {
			tags = strings.Split(q[4], ",")
		}
		visit(&urlfilter.DNSRequest{
			Hostname: strings.TrimSuffix(strings.ToLower(q[0]), "."),
			DNSType:  typ, ClientIP: ip,
			ClientIdentifiers: container.NewSortedSliceSet(q[3]),
			ClientTags:        container.NewSortedSliceSet(tags...),
		})
	}
	if err := sc.Err(); err != nil {
		panic(err)
	}
}

func answer(r filtering.Result, typ uint16) string {
	if r.CanonName != "" {
		return "cname:" + strings.TrimSuffix(r.CanonName, ".")
	}
	var ips []string
	if rw := r.DNSRewriteResult; rw != nil {
		for _, v := range rw.Response[typ] {
			ips = append(ips, v.(netip.Addr).String())
		}
		if len(ips) == 0 {
			return "rcode:" + dns.RcodeToString[rw.RCode]
		}
	} else {
		switch r.Reason {
		case filtering.NotFilteredNotFound:
			return "none"
		case filtering.NotFilteredAllowList:
			return "allow"
		case filtering.FilteredBlockList:
			for _, rule := range r.Rules {
				ip := rule.IP
				if ip.IsValid() && !ip.IsLoopback() && !ip.IsUnspecified() {
					ips = append(ips, ip.String())
				}
			}
			if len(ips) == 0 {
				return "block"
			}
		default:
			panic(r.Reason)
		}
	}
	slices.Sort(ips)
	return "ips:" + strings.Join(slices.Compact(ips), ",")
}

func check() {
	dir := must(os.MkdirTemp(os.Getenv("RF_DIR"), "reference-"))
	defer os.RemoveAll(dir)
	if err := os.Mkdir(filepath.Join(dir, "filters"), 0700); err != nil {
		panic(err)
	}
	cfg := &filtering.Config{DataDir: dir, Logger: slog.New(slog.DiscardHandler), FilteringEnabled: true}
	for i, key := range []string{"RF_LIST", "RF_ALLOW"} {
		name := os.Getenv(key)
		if name == "" {
			continue
		}
		var flt filtering.FilterYAML
		flt.Enabled = true
		flt.ID = 1
		if i == 1 {
			flt.ID = 2
		}
		flt.URL = fmt.Sprintf("https://unused.invalid/%d", flt.ID)
		if err := os.Symlink(must(filepath.Abs(name)), flt.Path(dir)); err != nil {
			panic(err)
		}
		if i == 0 {
			cfg.Filters = []filtering.FilterYAML{flt}
		} else {
			cfg.WhitelistFilters = []filtering.FilterYAML{flt}
		}
	}
	if name := os.Getenv("RF_CUSTOM"); name != "" {
		cfg.UserRules = strings.Split(string(must(os.ReadFile(name))), "\n")
	}
	filter := must(filtering.New(cfg, nil))
	defer filter.Close()
	filter.EnableFilters(false)
	out := bufio.NewWriter(os.Stdout)
	queries(func(q *urlfilter.DNSRequest) {
		s := &filtering.Settings{ProtectionEnabled: true, FilteringEnabled: true, ClientIP: q.ClientIP,
			ClientName: q.ClientIdentifiers.Values()[0], ClientTags: q.ClientTags.Values()}
		result := must(filter.CheckHostRules(q.Hostname, q.DNSType, s))
		fmt.Fprintln(out, answer(result, q.DNSType))
	})
	if err := out.Flush(); err != nil {
		panic(err)
	}
}

// Measure just the public file-backed DNS engine. Keep IPC, request parsing,
// presentation of responses and the higher-level application out of the timings.
func speed() {
	start := time.Now()
	list := must(filterlist.NewFile(&filterlist.FileConfig{ID: 1, Path: os.Getenv("RF_LIST"), IgnoreCosmetic: true}))
	store := must(filterlist.NewRuleStorage([]filterlist.Interface{list}))
	defer store.Close()
	engine := urlfilter.NewDNSEngine(store)
	build := time.Since(start)
	var batch []*urlfilter.DNSRequest
	queries(func(q *urlfilter.DNSRequest) { batch = append(batch, q) })
	if len(batch) == 0 {
		panic("empty query batch")
	}
	var hits int
	run := func() {
		for _, q := range batch {
			if _, ok := engine.MatchRequest(q); ok {
				hits++
			}
		}
	}
	start = time.Now()
	run()
	cold := time.Since(start)
	start = time.Now()
	for range 10 {
		run()
	}
	elapsed := time.Since(start)
	times := make([]int64, len(batch))
	for i, q := range batch {
		start = time.Now()
		_, ok := engine.MatchRequest(q)
		times[i] = time.Since(start).Nanoseconds()
		if ok {
			hits++
		}
	}
	slices.Sort(times)
	p := func(percent int) int64 { return times[(len(times)*percent+99)/100-1] }
	err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"build_ms": build.Seconds() * 1e3, "cold_ms": cold.Seconds() * 1e3, "qps": float64(len(batch)*10) / elapsed.Seconds(),
		"p50_ns": p(50), "p95_ns": p(95), "p99_ns": p(99), "hits": hits, "accepted": engine.RulesCount(),
	})
	if err != nil {
		panic(err)
	}
}

func main() {
	switch os.Getenv("RF_MODE") {
	case "check":
		check()
	case "speed":
		speed()
	default:
		log.Fatal("unknown RF_MODE")
	}
}
