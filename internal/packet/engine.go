package packet

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/netweed/netweed/pkg/logger"
	"go.uber.org/zap"
)

type PacketResult struct {
	IP    netip.Addr
	Alive bool
	TTL   int
	IPID  uint16
	RTT   time.Duration
}

type Engine struct {
	srcIP      netip.Addr
	timeout    time.Duration
	retryCount int
	mu         sync.Mutex
	sequence   uint16
	log        *zap.Logger
}

func NewEngine(timeout time.Duration, retryCount int) (*Engine, error) {
	log := logger.GetLogger()

	srcIP, err := getSourceIP()
	if err != nil {
		return nil, fmt.Errorf("failed to get source IP: %w", err)
	}

	log.Info("packet engine initialized", zap.String("src_ip", srcIP.String()))

	return &Engine{
		srcIP:      srcIP,
		timeout:    timeout,
		retryCount: retryCount,
		sequence:   0,
		log:        log,
	}, nil
}

func getSourceIP() (netip.Addr, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return netip.Addr{}, err
	}

	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok {
				if ipNet.IP.To4() != nil && ipNet.IP.IsPrivate() {
					ip, ok := netip.AddrFromSlice(ipNet.IP)
					if ok {
						return ip, nil
					}
				}
			}
		}
	}

	return netip.Addr{}, fmt.Errorf("no suitable source IP found")
}

func (e *Engine) Close() {
}

func (e *Engine) nextSequence() uint16 {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sequence++
	return e.sequence
}

func (e *Engine) SendICMP(ctx context.Context, dstIP netip.Addr) (*PacketResult, error) {
	result := &PacketResult{
		IP:    dstIP,
		Alive: false,
	}

	for i := 0; i < e.retryCount; i++ {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		default:
		}

		startTime := time.Now()

		conn, err := net.DialTimeout("ip4:icmp", dstIP.String(), e.timeout)
		if err != nil {
			continue
		}
		defer conn.Close()

		seq := e.nextSequence()
		icmpMsg := makeICMPEchoRequest(seq)

		conn.SetDeadline(time.Now().Add(e.timeout))
		if _, err := conn.Write(icmpMsg); err != nil {
			continue
		}

		reply := make([]byte, 64)
		n, err := conn.Read(reply)
		if err != nil {
			continue
		}

		if n >= 20+8 {
			ipHeader := reply[:20]
			ttl := int(ipHeader[8])
			ipID := uint16(ipHeader[4])<<8 | uint16(ipHeader[5])

			icmpHeader := reply[20:28]
			if icmpHeader[0] == 0 {
				result.Alive = true
				result.RTT = time.Since(startTime)
				result.TTL = int(ttl)
				result.IPID = ipID
				return result, nil
			}
		}
	}

	return result, nil
}

func makeICMPEchoRequest(seq uint16) []byte {
	msg := make([]byte, 8)
	msg[0] = 8
	msg[1] = 0
	msg[2] = 0
	msg[3] = 0
	msg[4] = byte(seq >> 8)
	msg[5] = byte(seq)
	msg[6] = 0
	msg[7] = 0

	cs := checksum(msg)
	msg[2] = byte(cs >> 8)
	msg[3] = byte(cs)

	return msg
}

func checksum(b []byte) uint16 {
	csum := 0
	for i := 0; i < len(b)-1; i += 2 {
		csum += int(b[i])<<8 | int(b[i+1])
	}
	if len(b)%2 == 1 {
		csum += int(b[len(b)-1]) << 8
	}
	csum = (csum >> 16) + (csum & 0xffff)
	csum = csum + (csum >> 16)
	return ^uint16(csum)
}

func (e *Engine) SendBatch(ctx context.Context, ips []netip.Addr, results chan<- *PacketResult) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 100)

	for _, ip := range ips {
		select {
		case <-ctx.Done():
			return
		default:
		}

		wg.Add(1)
		go func(targetIP netip.Addr) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			result, err := e.SendICMP(ctx, targetIP)
			if err != nil {
				e.log.Debug("ICMP probe failed", zap.Error(err), zap.String("ip", targetIP.String()))
			}
			results <- result
		}(ip)
	}

	wg.Wait()
}

func (e *Engine) GetSourceIP() netip.Addr {
	return e.srcIP
}
