package scope

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

// BlockedError is returned when the policy refuses a connection.
type BlockedError struct{ Decision Decision }

func (e *BlockedError) Error() string {
	return fmt.Sprintf("connection refused by scope policy: %s %s", e.Decision.Reason, e.Decision.Detail)
}

// Transport returns an http.Transport that can only connect to addresses the policy permits.
// The check runs in net.Dialer.Control, after DNS resolution, on the literal address being
// dialled - so a DNS answer that changes between "check" and "use" cannot slip through.
// Environment proxies are ignored.
func (p *Policy) Transport(connectTimeout, readTimeout time.Duration, remote *sync.Map) *http.Transport {
	dialer := &net.Dialer{
		Timeout: connectTimeout,
		Control: func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return &BlockedError{Decision{false, "invalid_ip", "", address}}
			}
			if d := p.EvaluateIP(ap.Addr()); !d.Allowed {
				return &BlockedError{d}
			}
			return nil
		},
	}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err == nil && remote != nil {
				if host, _, e := net.SplitHostPort(addr); e == nil {
					if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
						remote.Store(host, ra.IP.String())
					}
				}
			}
			return conn, err
		},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   connectTimeout,
		ResponseHeaderTimeout: readTimeout,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       15 * time.Second,
		DisableCompression:    false,
		ForceAttemptHTTP2:     false,
	}
}
