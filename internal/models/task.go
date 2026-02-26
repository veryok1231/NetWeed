package models

import (
	"net/netip"
	"time"
)

type TaskStatus int

const (
	StatusPending TaskStatus = iota
	StatusSampling
	StatusScanning
	StatusAnalyzing
	StatusCompleted
	StatusFailed
)

func (s TaskStatus) String() string {
	switch s {
	case StatusPending:
		return "pending"
	case StatusSampling:
		return "sampling"
	case StatusScanning:
		return "scanning"
	case StatusAnalyzing:
		return "analyzing"
	case StatusCompleted:
		return "completed"
	case StatusFailed:
		return "failed"
	default:
		return "unknown"
	}
}

type Verdict string

const (
	VerdictClean      Verdict = "clean"
	VerdictProxy      Verdict = "proxy"
	VerdictSuspicious Verdict = "suspicious"
)

type IPResult struct {
	IP        netip.Addr
	Alive     bool
	TTL       int
	IPID      uint16
	RTT       time.Duration
	HTTPHash  string
	CertHash  string
	SSHBanner string
	HTTPTitle string
}

type SampleResult struct {
	TaskID   string
	AliveIPs []netip.Addr
	AllAlive bool
}

type AnalysisResult struct {
	TaskID           string
	AliveCount       int
	AliveRate        float64
	UniqueTTLs       []int
	TTLVariance      float64
	TTLStdDev        float64
	IPIDSequential   bool
	UniqueHTTPHashes int
	UniqueCertHashes int
	IsProxy          bool
	ProxyReason      string
	Confidence       float64
}

type Task struct {
	ID        string
	Network   netip.Prefix
	Status    TaskStatus
	Sample    *SampleResult
	IPResults []IPResult
	Analysis  *AnalysisResult
	Verdict   Verdict
	StartTime time.Time
	EndTime   time.Time
	Error     error
}

func NewTask(id string, network netip.Prefix) *Task {
	return &Task{
		ID:        id,
		Network:   network,
		Status:    StatusPending,
		IPResults: make([]IPResult, 0),
		Verdict:   VerdictClean,
	}
}
