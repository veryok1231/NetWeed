package analyzer

import (
	"fmt"
	"sort"

	"github.com/netweed/netweed/internal/config"
	"github.com/netweed/netweed/internal/models"
	"github.com/netweed/netweed/pkg/logger"
	"go.uber.org/zap"
)

type Analyzer struct {
	config *config.Config
	log    *zap.Logger
}

func NewAnalyzer(cfg *config.Config) *Analyzer {
	return &Analyzer{
		config: cfg,
		log:    logger.GetLogger(),
	}
}

func (a *Analyzer) Analyze(task *models.Task) *models.AnalysisResult {
	task.Status = models.StatusAnalyzing

	aliveCount := 0
	aliveIPs := make([]models.IPResult, 0)

	for _, result := range task.IPResults {
		if result.Alive {
			aliveCount++
			aliveIPs = append(aliveIPs, result)
		}
	}

	aliveRate := float64(aliveCount) / 254.0

	uniqueTTLs, ttlVariance, ttlStdDev := a.analyzeTTL(aliveIPs)
	ipidSequential := a.analyzeIPID(aliveIPs)
	uniqueHTTPHashes, uniqueCertHashes := a.analyzeFingerprint(aliveIPs)

	result := &models.AnalysisResult{
		TaskID:           task.ID,
		AliveCount:       aliveCount,
		AliveRate:        aliveRate,
		UniqueTTLs:       uniqueTTLs,
		TTLVariance:      ttlVariance,
		TTLStdDev:        ttlStdDev,
		IPIDSequential:   ipidSequential,
		UniqueHTTPHashes: uniqueHTTPHashes,
		UniqueCertHashes: uniqueCertHashes,
	}

	isProxy, reason, confidence := a.calculateVerdict(result, task.Sample)
	result.IsProxy = isProxy
	result.ProxyReason = reason
	result.Confidence = confidence

	a.log.Info("analysis completed",
		zap.String("task_id", task.ID),
		zap.Int("alive_count", aliveCount),
		zap.Float64("alive_rate", aliveRate),
		zap.Int("unique_ttls", len(uniqueTTLs)),
		zap.Bool("ipid_sequential", ipidSequential),
		zap.Bool("is_proxy", isProxy),
		zap.Float64("confidence", confidence),
	)

	return result
}

func (a *Analyzer) analyzeTTL(results []models.IPResult) ([]int, float64, float64) {
	if len(results) == 0 {
		return []int{}, 0, 0
	}

	ttlMap := make(map[int]int)
	ttls := make([]float64, 0, len(results))

	for _, r := range results {
		if r.TTL > 0 {
			ttlMap[r.TTL]++
			ttls = append(ttls, float64(r.TTL))
		}
	}

	uniqueTTLs := make([]int, 0, len(ttlMap))
	for ttl := range ttlMap {
		uniqueTTLs = append(uniqueTTLs, ttl)
	}
	sort.Ints(uniqueTTLs)

	if len(ttls) == 0 {
		return uniqueTTLs, 0, 0
	}

	mean := 0.0
	for _, t := range ttls {
		mean += t
	}
	mean /= float64(len(ttls))

	variance := 0.0
	for _, t := range ttls {
		variance += (t - mean) * (t - mean)
	}
	variance /= float64(len(ttls))

	stdDev := variance
	if stdDev > 0 {
		stdDev = sqrt(variance)
	}

	return uniqueTTLs, variance, stdDev
}

func (a *Analyzer) analyzeIPID(results []models.IPResult) bool {
	if len(results) < 3 {
		return false
	}

	ipids := make([]uint16, 0, len(results))
	for _, r := range results {
		if r.IPID > 0 {
			ipids = append(ipids, r.IPID)
		}
	}

	if len(ipids) < 3 {
		return false
	}

	sort.Slice(ipids, func(i, j int) bool {
		return ipids[i] < ipids[j]
	})

	sequentialCount := 0
	for i := 1; i < len(ipids); i++ {
		if ipids[i]-ipids[i-1] <= 10 {
			sequentialCount++
		}
	}

	sequentialRatio := float64(sequentialCount) / float64(len(ipids)-1)
	return sequentialRatio > 0.8
}

func (a *Analyzer) analyzeFingerprint(results []models.IPResult) (int, int) {
	httpHashMap := make(map[string]int)
	certHashMap := make(map[string]int)

	for _, r := range results {
		if r.HTTPHash != "" {
			httpHashMap[r.HTTPHash]++
		}
		if r.CertHash != "" {
			certHashMap[r.CertHash]++
		}
	}

	return len(httpHashMap), len(certHashMap)
}

func (a *Analyzer) calculateVerdict(analysis *models.AnalysisResult, sample *models.SampleResult) (bool, string, float64) {
	if sample != nil && sample.AllAlive {
		return true, "blackhole_sampling: all sampled IPs are alive", 0.95
	}

	if analysis.AliveCount >= a.config.AliveThreshold {
		ttlIdentical := len(analysis.UniqueTTLs) == 1
		httpIdentical := analysis.UniqueHTTPHashes == 1 && analysis.UniqueHTTPHashes > 0
		certIdentical := analysis.UniqueCertHashes == 1 && analysis.UniqueCertHashes > 0

		if ttlIdentical {
			reason := fmt.Sprintf("high_alive_rate (%d/%d) with identical TTL (%d)",
				analysis.AliveCount, 254, analysis.UniqueTTLs[0])
			confidence := 0.85
			if analysis.IPIDSequential {
				confidence = 0.95
			}
			return true, reason, confidence
		}

		if httpIdentical || certIdentical {
			reason := fmt.Sprintf("high_alive_rate (%d/%d) with identical fingerprint",
				analysis.AliveCount, 254)
			return true, reason, 0.80
		}

		if analysis.IPIDSequential {
			reason := fmt.Sprintf("high_alive_rate (%d/%d) with sequential IPID",
				analysis.AliveCount, 254)
			return true, reason, 0.75
		}
	}

	if analysis.TTLVariance == 0 && analysis.AliveCount > 0 {
		return true, "zero_ttl_variance: all IPs have identical TTL", 0.70
	}

	if analysis.AliveCount > 200 && analysis.TTLStdDev < 5 {
		return true, "suspicious: very low TTL variance with high alive count", 0.60
	}

	return false, "", 0.0
}

func sqrt(x float64) float64 {
	if x <= 0 {
		return 0
	}

	z := x
	for i := 0; i < 100; i++ {
		z = (z + x/z) / 2
	}
	return z
}
