package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"time"

	"github.com/netweed/netweed/internal/config"
	"github.com/netweed/netweed/pkg/logger"
	"go.uber.org/zap"
)

type ProbeResult struct {
	IP        netip.Addr
	Port      int
	HTTPTitle string
	HTTPHash  string
	CertHash  string
	SSHBanner string
	Error     error
}

type Probe struct {
	config     *config.Config
	httpClient *http.Client
	log        *zap.Logger
}

func NewProbe(cfg *config.Config) *Probe {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
		DialContext: (&net.Dialer{
			Timeout:   cfg.Timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   cfg.Timeout,
		ResponseHeaderTimeout: cfg.Timeout,
	}

	return &Probe{
		config: cfg,
		httpClient: &http.Client{
			Timeout:   cfg.Timeout,
			Transport: transport,
		},
		log: logger.GetLogger(),
	}
}

func (p *Probe) ProbeHTTP(ctx context.Context, ip netip.Addr, port int) *ProbeResult {
	result := &ProbeResult{
		IP:   ip,
		Port: port,
	}

	url := fmt.Sprintf("http://%s:%d", ip.String(), port)

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		result.Error = err
		return result
	}

	req.Header.Set("User-Agent", "NetWeed/1.0")
	req.Header.Set("Accept", "*/*")

	resp, err := p.httpClient.Do(req)
	if err != nil {
		result.Error = err
		return result
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		result.Error = err
		return result
	}

	result.HTTPTitle = p.extractTitle(body)
	result.HTTPHash = p.calculateHash(body)

	p.log.Debug("HTTP probe completed",
		zap.String("ip", ip.String()),
		zap.Int("port", port),
		zap.String("title", result.HTTPTitle),
	)

	return result
}

func (p *Probe) ProbeHTTPS(ctx context.Context, ip netip.Addr, port int) *ProbeResult {
	result := &ProbeResult{
		IP:   ip,
		Port: port,
	}

	dialer := &tls.Dialer{
		Config: &tls.Config{
			InsecureSkipVerify: true,
		},
		NetDialer: &net.Dialer{
			Timeout: p.config.Timeout,
		},
	}

	conn, err := dialer.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ip.String(), port))
	if err != nil {
		result.Error = err
		return result
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		result.Error = fmt.Errorf("not a TLS connection")
		return result
	}

	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		buf := bytes.NewBuffer(nil)
		for _, c := range state.PeerCertificates {
			buf.Write(c.Raw)
		}
		result.CertHash = p.calculateHash(buf.Bytes())
	}

	p.log.Debug("HTTPS probe completed",
		zap.String("ip", ip.String()),
		zap.Int("port", port),
		zap.String("cert_hash", result.CertHash),
	)

	return result
}

func (p *Probe) ProbeSSH(ctx context.Context, ip netip.Addr, port int) *ProbeResult {
	result := &ProbeResult{
		IP:   ip,
		Port: port,
	}

	d := net.Dialer{Timeout: p.config.Timeout}
	conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ip.String(), port))
	if err != nil {
		result.Error = err
		return result
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(p.config.Timeout))

	buffer := make([]byte, 256)
	n, err := conn.Read(buffer)
	if err != nil {
		result.Error = err
		return result
	}

	banner := string(buffer[:n])
	banner = sanitizeSSHBanner(banner)
	result.SSHBanner = banner

	p.log.Debug("SSH probe completed",
		zap.String("ip", ip.String()),
		zap.Int("port", port),
		zap.String("banner", banner),
	)

	return result
}

func (p *Probe) ProbeAll(ctx context.Context, ip netip.Addr, cfg *config.Config) *ProbeResult {
	result := &ProbeResult{
		IP: ip,
	}

	for _, port := range cfg.ProbePorts {
		select {
		case <-ctx.Done():
			result.Error = ctx.Err()
			return result
		default:
		}

		var probeResult *ProbeResult

		switch port {
		case 80:
			if cfg.ProbeHTTP {
				probeResult = p.ProbeHTTP(ctx, ip, port)
			}
		case 443:
			if cfg.ProbeHTTPS {
				probeResult = p.ProbeHTTPS(ctx, ip, port)
			}
		case 22:
			if cfg.ProbeSSH {
				probeResult = p.ProbeSSH(ctx, ip, port)
			}
		default:
			probeResult = p.ProbeHTTP(ctx, ip, port)
		}

		if probeResult != nil {
			if probeResult.HTTPTitle != "" && result.HTTPTitle == "" {
				result.HTTPTitle = probeResult.HTTPTitle
			}
			if probeResult.HTTPHash != "" && result.HTTPHash == "" {
				result.HTTPHash = probeResult.HTTPHash
			}
			if probeResult.CertHash != "" && result.CertHash == "" {
				result.CertHash = probeResult.CertHash
			}
			if probeResult.SSHBanner != "" && result.SSHBanner == "" {
				result.SSHBanner = probeResult.SSHBanner
			}
		}
	}

	return result
}

func (p *Probe) extractTitle(body []byte) string {
	re := regexp.MustCompile(`<title[^>]*>([^<]+)</title>`)
	matches := re.FindSubmatch(body)
	if len(matches) > 1 {
		return string(matches[1])
	}
	return ""
}

func (p *Probe) calculateHash(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func sanitizeSSHBanner(banner string) string {
	if len(banner) > 0 && banner[len(banner)-1] == '\n' {
		banner = banner[:len(banner)-1]
	}
	if len(banner) > 0 && banner[len(banner)-1] == '\r' {
		banner = banner[:len(banner)-1]
	}
	if len(banner) > 256 {
		banner = banner[:256]
	}
	return banner
}
