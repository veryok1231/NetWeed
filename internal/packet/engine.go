package packet

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/netweed/netweed/pkg/logger"
	"go.uber.org/zap"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type PacketResult struct {
	IP    netip.Addr
	Alive bool
	TTL   int
	IPID  uint16
	RTT   time.Duration
}

type pendingProbe struct {
	ch       chan *PacketResult
	sendTime time.Time
	dstIP    netip.Addr
}

type Engine struct {
	srcIP      netip.Addr
	srcMAC     net.HardwareAddr
	gatewayMAC net.HardwareAddr
	iface      *net.Interface
	timeout    time.Duration
	retryCount int
	mu         sync.Mutex
	sequence   uint16
	icmpID     uint16
	pending    sync.Map
	conn       *icmp.PacketConn
	ctx        context.Context
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	log        *zap.Logger
	stats      EngineStats
	statsMu    sync.Mutex
}

type EngineStats struct {
	PacketsSent uint64
	PacketsRecv uint64
	PacketsLost uint64
	BytesSent   uint64
	BytesRecv   uint64
}

func NewEngine(timeout time.Duration, retryCount int) (*Engine, error) {
	log := logger.GetLogger()

	iface, srcIP, srcMAC, err := getDefaultInterface()
	if err != nil {
		return nil, fmt.Errorf("failed to get network interface: %w", err)
	}

	gatewayMAC, err := getGatewayMAC(iface, srcIP)
	if err != nil {
		log.Warn("failed to get gateway MAC, will use broadcast", zap.Error(err))
		gatewayMAC, _ = net.ParseMAC("ff:ff:ff:ff:ff:ff")
	}

	ctx, cancel := context.WithCancel(context.Background())

	engine := &Engine{
		srcIP:      srcIP,
		srcMAC:     srcMAC,
		gatewayMAC: gatewayMAC,
		iface:      iface,
		timeout:    timeout,
		retryCount: retryCount,
		sequence:   0,
		icmpID:     uint16(time.Now().UnixNano() & 0xFFFF),
		pending:    sync.Map{},
		ctx:        ctx,
		cancel:     cancel,
		log:        log,
	}

	conn, err := icmp.ListenPacket("ip4:icmp", srcIP.String())
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to create ICMP socket: %w (hint: need root privilege)", err)
	}
	engine.conn = conn

	engine.wg.Add(1)
	go engine.receiverLoop()

	log.Info("packet engine initialized",
		zap.String("src_ip", srcIP.String()),
		zap.String("interface", iface.Name),
		zap.String("src_mac", srcMAC.String()),
		zap.String("gateway_mac", gatewayMAC.String()),
	)

	return engine, nil
}

func getDefaultInterface() (*net.Interface, netip.Addr, net.HardwareAddr, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, netip.Addr{}, nil, err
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
						return &iface, ip, iface.HardwareAddr, nil
					}
				}
			}
		}
	}

	return nil, netip.Addr{}, nil, fmt.Errorf("no suitable network interface found")
}

func getGatewayMAC(iface *net.Interface, srcIP netip.Addr) (net.HardwareAddr, error) {
	file, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, err
	}

	lines := make([]byte, 0)
	for _, b := range file {
		lines = append(lines, b)
	}

	gatewayIP := ""
	found := false
	for i := 0; i < len(lines); i++ {
		if lines[i] == '\n' && !found {
			start := 0
			for j := i - 1; j >= 0 && lines[j] != '\n'; j-- {
				start = j
			}
			line := string(lines[start:i])
			if len(line) > 0 && line[0] != 'I' {
				fields := make([]string, 0)
				startField := 0
				for k := 0; k <= len(line); k++ {
					if k == len(line) || line[k] == '\t' {
						fields = append(fields, line[startField:k])
						startField = k + 1
					}
				}
				if len(fields) >= 3 && fields[1] == "00000000" {
					gatewayHex := fields[2]
					if gatewayHex != "00000000" {
						gatewayIP = parseHexIP(gatewayHex)
						found = true
						break
					}
				}
			}
		}
	}

	if gatewayIP == "" {
		return nil, fmt.Errorf("no default gateway found")
	}

	mac, err := arpRequest(iface, srcIP.String(), gatewayIP)
	if err != nil {
		return nil, fmt.Errorf("ARP request failed for gateway %s: %w", gatewayIP, err)
	}

	return mac, nil
}

func parseHexIP(hex string) string {
	if len(hex) != 8 {
		return ""
	}
	b := make([]byte, 4)
	for i := 0; i < 4; i++ {
		var v byte
		for j := 0; j < 2; j++ {
			c := hex[i*2+j]
			v *= 16
			if c >= '0' && c <= '9' {
				v += c - '0'
			} else if c >= 'a' && c <= 'f' {
				v += c - 'a' + 10
			}
		}
		b[3-i] = v
	}
	return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
}

func arpRequest(iface *net.Interface, srcIP, dstIP string) (net.HardwareAddr, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(0x0806)))
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)

	ifaceIdx := 0
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		if i.Name == iface.Name {
			ifaceIdx = i.Index
			break
		}
	}

	srcMAC := iface.HardwareAddr
	dstIPBytes := net.ParseIP(dstIP).To4()
	srcIPBytes := net.ParseIP(srcIP).To4()

	arpPacket := make([]byte, 42)

	arpPacket[0] = 0xff
	arpPacket[1] = 0xff
	arpPacket[2] = 0xff
	arpPacket[3] = 0xff
	arpPacket[4] = 0xff
	arpPacket[5] = 0xff
	copy(arpPacket[6:12], srcMAC)
	binary.BigEndian.PutUint16(arpPacket[12:14], 0x0806)

	binary.BigEndian.PutUint16(arpPacket[14:16], 1)
	binary.BigEndian.PutUint16(arpPacket[16:18], 0x0800)
	arpPacket[18] = 6
	arpPacket[19] = 4
	binary.BigEndian.PutUint16(arpPacket[20:22], 1)
	copy(arpPacket[22:28], srcMAC)
	copy(arpPacket[28:32], srcIPBytes)
	arpPacket[32] = 0
	arpPacket[33] = 0
	arpPacket[34] = 0
	arpPacket[35] = 0
	arpPacket[36] = 0
	arpPacket[37] = 0
	copy(arpPacket[38:42], dstIPBytes)

	var ll syscall.SockaddrLinklayer
	ll.Protocol = htons(0x0806)
	ll.Ifindex = ifaceIdx
	ll.Hatype = 1
	ll.Pkttype = 0

	if err := syscall.Sendto(fd, arpPacket, 0, &ll); err != nil {
		return nil, err
	}

	timeout := time.After(2 * time.Second)
	buf := make([]byte, 128)
	for {
		select {
		case <-timeout:
			return nil, fmt.Errorf("ARP timeout")
		default:
		}

		tv := syscall.NsecToTimeval(100 * 1000000)
		_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if err == syscall.EAGAIN || err == syscall.EWOULDBLOCK {
				continue
			}
			return nil, err
		}
		if n >= 42 && binary.BigEndian.Uint16(buf[12:14]) == 0x0806 {
			if binary.BigEndian.Uint16(buf[20:22]) == 2 {
				replySrcIP := net.IP(buf[28:32]).String()
				if replySrcIP == dstIP {
					mac := make(net.HardwareAddr, 6)
					copy(mac, buf[22:28])
					return mac, nil
				}
			}
		}
	}
}

func htons(i uint16) uint16 {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, i)
	return binary.LittleEndian.Uint16(b)
}

func (e *Engine) Close() {
	e.cancel()
	e.wg.Wait()
	if e.conn != nil {
		e.conn.Close()
	}
	e.log.Info("packet engine closed",
		zap.Uint64("packets_sent", e.stats.PacketsSent),
		zap.Uint64("packets_recv", e.stats.PacketsRecv),
		zap.Uint64("packets_lost", e.stats.PacketsLost),
	)
}

func (e *Engine) nextSequence() uint16 {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sequence++
	if e.sequence == 0 {
		e.sequence = 1
	}
	return e.sequence
}

func (e *Engine) receiverLoop() {
	defer e.wg.Done()

	buf := make([]byte, 1500)

	for {
		select {
		case <-e.ctx.Done():
			return
		default:
		}

		e.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, srcAddr, err := e.conn.ReadFrom(buf)
		if err != nil {
			if netErr, ok := err.(*net.OpError); ok && netErr.Timeout() {
				continue
			}
			if e.ctx.Err() != nil {
				return
			}
			continue
		}

		atomic.AddUint64(&e.stats.BytesRecv, uint64(n))

		if n < 8 {
			continue
		}

		msg := buf[:n]
		if msg[0] != 0 {
			continue
		}

		recvSeq := binary.BigEndian.Uint16(msg[6:8])
		recvID := binary.BigEndian.Uint16(msg[4:6])

		if recvID != e.icmpID {
			continue
		}

		srcIPStr := srcAddr.String()
		srcIP, err := netip.ParseAddr(srcIPStr)
		if err != nil {
			continue
		}

		key := fmt.Sprintf("%d-%s", recvSeq, srcIP.String())
		if probe, ok := e.pending.Load(key); ok {
			p := probe.(*pendingProbe)

			ipHeaderLen := 20
			if n >= ipHeaderLen+8 {
				ttl := int(buf[8])
				ipID := binary.BigEndian.Uint16(buf[4:6])

				result := &PacketResult{
					IP:    srcIP,
					Alive: true,
					TTL:   ttl,
					IPID:  ipID,
					RTT:   time.Since(p.sendTime),
				}

				select {
				case p.ch <- result:
				default:
				}

				e.pending.Delete(key)
				atomic.AddUint64(&e.stats.PacketsRecv, 1)
			}
		}
	}
}

func (e *Engine) SendICMP(ctx context.Context, dstIP netip.Addr) (*PacketResult, error) {
	result := &PacketResult{
		IP:    dstIP,
		Alive: false,
	}

	for retry := 0; retry < e.retryCount; retry++ {
		select {
		case <-ctx.Done():
			return result, ctx.Err()
		default:
		}

		seq := e.nextSequence()
		key := fmt.Sprintf("%d-%s", seq, dstIP.String())

		ch := make(chan *PacketResult, 1)
		probe := &pendingProbe{
			ch:       ch,
			sendTime: time.Now(),
			dstIP:    dstIP,
		}
		e.pending.Store(key, probe)

		msg := &icmp.Message{
			Type: ipv4.ICMPTypeEcho,
			Code: 0,
			Body: &icmp.Echo{
				ID:  int(e.icmpID),
				Seq: int(seq),
			},
		}

		msgBytes, err := msg.Marshal(nil)
		if err != nil {
			e.pending.Delete(key)
			continue
		}

		dstAddr := &net.IPAddr{IP: dstIP.AsSlice()}
		n, err := e.conn.WriteTo(msgBytes, dstAddr)
		if err != nil {
			e.pending.Delete(key)
			continue
		}

		atomic.AddUint64(&e.stats.PacketsSent, 1)
		atomic.AddUint64(&e.stats.BytesSent, uint64(n))

		select {
		case <-ctx.Done():
			e.pending.Delete(key)
			return result, ctx.Err()
		case <-time.After(e.timeout):
			e.pending.Delete(key)
			atomic.AddUint64(&e.stats.PacketsLost, 1)
			continue
		case resp := <-ch:
			return resp, nil
		}
	}

	return result, nil
}

func (e *Engine) SendBatch(ctx context.Context, ips []netip.Addr, results chan<- *PacketResult) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 100)

	for _, ip := range ips {
		select {
		case <-ctx.Done():
			break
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
			select {
			case results <- result:
			case <-ctx.Done():
			}
		}(ip)
	}

	wg.Wait()
}

func (e *Engine) GetSourceIP() netip.Addr {
	return e.srcIP
}

func (e *Engine) GetInterface() *net.Interface {
	return e.iface
}

func (e *Engine) GetStats() EngineStats {
	return EngineStats{
		PacketsSent: atomic.LoadUint64(&e.stats.PacketsSent),
		PacketsRecv: atomic.LoadUint64(&e.stats.PacketsRecv),
		PacketsLost: atomic.LoadUint64(&e.stats.PacketsLost),
		BytesSent:   atomic.LoadUint64(&e.stats.BytesSent),
		BytesRecv:   atomic.LoadUint64(&e.stats.BytesRecv),
	}
}
