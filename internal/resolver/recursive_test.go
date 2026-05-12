package resolver

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/CyberScoper/vantagedns-server/edge/internal/config"
)

// startDNSServer стартует in-process miekg/dns server на random UDP port.
// Handler принимает все запросы и возвращает заданный response.
func startDNSServer(t *testing.T, handler dns.HandlerFunc) (addr string, stop func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: handler}
	ready := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(ready) }
	go func() {
		_ = srv.ActivateAndServe()
	}()
	select {
	case <-ready:
	case <-time.After(2 * time.Second):
		t.Fatal("test DNS server did not start in 2s")
	}
	return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }
}

func TestNew_DefaultUpstreams(t *testing.T) {
	r, err := New(config.ResolverConfig{CacheSize: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.upstreams) == 0 {
		t.Error("default upstreams should be set when none provided")
	}
}

func TestNew_InvalidCacheSizeReturnsError(t *testing.T) {
	if _, err := New(config.ResolverConfig{CacheSize: 0}); err == nil {
		t.Error("expected error for CacheSize=0")
	}
}

func TestResolve_ForwardsToUpstream(t *testing.T) {
	addr, stop := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(m)
		resp.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA,
					Class: dns.ClassINET, Ttl: 300},
				A: net.ParseIP("93.184.216.34"),
			},
		}
		_ = w.WriteMsg(resp)
	})
	defer stop()

	r, err := New(config.ResolverConfig{CacheSize: 100, Upstreams: []string{addr}})
	if err != nil {
		t.Fatal(err)
	}

	q := dns.Question{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	msg, _, cached, err := r.Resolve(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if cached {
		t.Error("first resolve must be cache miss")
	}
	if len(msg.Answer) != 1 {
		t.Errorf("expected 1 answer, got %d", len(msg.Answer))
	}
}

func TestResolve_CacheHitOnSecondCall(t *testing.T) {
	var requests atomic.Int32
	addr, stop := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		requests.Add(1)
		resp := new(dns.Msg)
		resp.SetReply(m)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "ex.example.", Rrtype: dns.TypeA,
				Class: dns.ClassINET, Ttl: 300},
			A: net.ParseIP("1.2.3.4"),
		}}
		_ = w.WriteMsg(resp)
	})
	defer stop()

	r, _ := New(config.ResolverConfig{CacheSize: 100, Upstreams: []string{addr}})
	q := dns.Question{Name: "ex.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	_, _, cached1, _ := r.Resolve(context.Background(), q)
	_, _, cached2, _ := r.Resolve(context.Background(), q)

	if cached1 {
		t.Error("first resolve should be miss")
	}
	if !cached2 {
		t.Error("second resolve should be cache hit")
	}
	if requests.Load() != 1 {
		t.Errorf("upstream должен быть hit ровно один раз, got %d", requests.Load())
	}
}

func TestResolve_FallbackToSecondUpstreamOnServfail(t *testing.T) {
	// Первый upstream возвращает SERVFAIL, второй — ok.
	addr1, stop1 := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(m)
		resp.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(resp)
	})
	defer stop1()

	addr2, stop2 := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(m)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "ok.example.", Rrtype: dns.TypeA,
				Class: dns.ClassINET, Ttl: 60},
			A: net.ParseIP("1.1.1.1"),
		}}
		_ = w.WriteMsg(resp)
	})
	defer stop2()

	r, _ := New(config.ResolverConfig{
		CacheSize: 100,
		Upstreams: []string{addr1, addr2},
	})

	q := dns.Question{Name: "ok.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	msg, _, _, err := r.Resolve(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Rcode != dns.RcodeSuccess {
		t.Errorf("ожидался SUCCESS от fallback'а, got %s",
			dns.RcodeToString[msg.Rcode])
	}
	if len(msg.Answer) != 1 {
		t.Errorf("ожидался 1 answer, got %d", len(msg.Answer))
	}
}

func TestResolve_AllUpstreamsServfailReturnsServfail(t *testing.T) {
	addr1, stop1 := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(m)
		resp.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(resp)
	})
	defer stop1()
	addr2, stop2 := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(m)
		resp.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(resp)
	})
	defer stop2()

	r, _ := New(config.ResolverConfig{
		CacheSize: 100,
		Upstreams: []string{addr1, addr2},
	})

	q := dns.Question{Name: "fail.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	msg, _, _, err := r.Resolve(context.Background(), q)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Rcode != dns.RcodeServerFailure {
		t.Errorf("expected SERVFAIL, got %s", dns.RcodeToString[msg.Rcode])
	}
}

func TestResolve_ContextCancellation(t *testing.T) {
	addr, stop := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		time.Sleep(500 * time.Millisecond)
		resp := new(dns.Msg)
		resp.SetReply(m)
		_ = w.WriteMsg(resp)
	})
	defer stop()

	r, _ := New(config.ResolverConfig{CacheSize: 100, Upstreams: []string{addr}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	q := dns.Question{Name: "slow.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	_, _, _, err := r.Resolve(ctx, q)
	if err == nil {
		t.Error("expected error from cancelled context")
	}
}

func TestStats_IncrementsCorrectly(t *testing.T) {
	addr, stop := startDNSServer(t, func(w dns.ResponseWriter, m *dns.Msg) {
		resp := new(dns.Msg)
		resp.SetReply(m)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "stats.example.", Rrtype: dns.TypeA,
				Class: dns.ClassINET, Ttl: 300},
			A: net.ParseIP("1.2.3.4"),
		}}
		_ = w.WriteMsg(resp)
	})
	defer stop()

	r, _ := New(config.ResolverConfig{CacheSize: 100, Upstreams: []string{addr}})
	q := dns.Question{Name: "stats.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}

	r.Resolve(context.Background(), q) // miss
	r.Resolve(context.Background(), q) // hit
	r.Resolve(context.Background(), q) // hit

	s := r.Stats()
	if s.Misses != 1 {
		t.Errorf("expected 1 miss, got %d", s.Misses)
	}
	if s.Hits != 2 {
		t.Errorf("expected 2 hits, got %d", s.Hits)
	}
}

func TestResolve_AllUpstreamsUnreachableReturnsError(t *testing.T) {
	r, _ := New(config.ResolverConfig{
		CacheSize: 100,
		// Заведомо мёртвые: 1.2.3.4:53 не отвечает
		Upstreams: []string{"127.0.0.1:1"},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	q := dns.Question{Name: "x.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	_, _, _, err := r.Resolve(ctx, q)
	if err == nil {
		t.Error("expected error when all upstreams unreachable")
	}
	if r.Stats().UpErrors != 1 {
		t.Errorf("UpErrors not incremented: %d", r.Stats().UpErrors)
	}
}
