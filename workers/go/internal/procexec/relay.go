package procexec

import (
	"io"
	"net"
	"sync"
)

// Relay accepts TCP connections on listenAddr and forwards each one to a Unix socket.
//
// It exists for network-isolated tools: inside an empty network namespace the tool can reach
// only this loopback listener, and the Unix socket on the other side is APIsec's scope proxy.
// The relay itself makes no decisions; every byte it carries is judged by the proxy.
func Relay(listenAddr, unixPath string) (net.Listener, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				up, err := net.Dial("unix", unixPath)
				if err != nil {
					return
				}
				defer up.Close()
				var wg sync.WaitGroup
				wg.Add(2)
				pipe := func(dst, src net.Conn) {
					defer wg.Done()
					io.Copy(dst, src)
					if cw, ok := dst.(interface{ CloseWrite() error }); ok {
						cw.CloseWrite()
					}
				}
				go pipe(up, c)
				go pipe(c, up)
				wg.Wait()
			}(conn)
		}
	}()
	return ln, nil
}
