package reporter

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/netweed/netweed/internal/config"
	"github.com/netweed/netweed/internal/models"
	"github.com/netweed/netweed/pkg/logger"
	"go.uber.org/zap"
)

type ValidAsset struct {
	IP        string `json:"ip" csv:"ip"`
	TTL       int    `json:"ttl" csv:"ttl"`
	RTT       string `json:"rtt" csv:"rtt"`
	HTTPTitle string `json:"http_title,omitempty" csv:"http_title"`
	Network   string `json:"network" csv:"network"`
}

type ProxyNetwork struct {
	Network    string   `json:"network" csv:"network"`
	Reason     string   `json:"reason" csv:"reason"`
	Confidence float64  `json:"confidence" csv:"confidence"`
	SampleIPs  []string `json:"sample_ips,omitempty" csv:"sample_ips"`
}

type ScanSummary struct {
	ScanTime      string `json:"scan_time"`
	TargetCIDR    string `json:"target_cidr"`
	TotalNetworks int    `json:"total_networks"`
	ProxyNetworks int    `json:"proxy_networks"`
	CleanNetworks int    `json:"clean_networks"`
	TotalAssets   int    `json:"total_assets"`
	Duration      string `json:"duration"`
}

type Reporter struct {
	config     *config.Config
	outputPath string
	format     string
	log        *zap.Logger
}

func NewReporter(cfg *config.Config) *Reporter {
	return &Reporter{
		config:     cfg,
		outputPath: cfg.OutputPath,
		format:     cfg.OutputFormat,
		log:        logger.GetLogger(),
	}
}

func (r *Reporter) Generate(tasks []*models.Task, startTime time.Time) error {
	validAssets := make([]ValidAsset, 0)
	proxyNetworks := make([]ProxyNetwork, 0)

	for _, task := range tasks {
		if task.Verdict == models.VerdictProxy {
			sampleIPs := make([]string, 0)
			if task.Sample != nil {
				for _, ip := range task.Sample.AliveIPs {
					sampleIPs = append(sampleIPs, ip.String())
				}
			}

			proxyNetworks = append(proxyNetworks, ProxyNetwork{
				Network:    task.Network.String(),
				Reason:     task.Analysis.ProxyReason,
				Confidence: task.Analysis.Confidence,
				SampleIPs:  sampleIPs,
			})
		} else if task.Verdict == models.VerdictClean {
			for _, ipResult := range task.IPResults {
				if ipResult.Alive {
					validAssets = append(validAssets, ValidAsset{
						IP:        ipResult.IP.String(),
						TTL:       ipResult.TTL,
						RTT:       ipResult.RTT.String(),
						HTTPTitle: ipResult.HTTPTitle,
						Network:   task.Network.String(),
					})
				}
			}
		}
	}

	summary := ScanSummary{
		ScanTime:      startTime.Format(time.RFC3339),
		TargetCIDR:    r.config.TargetCIDR,
		TotalNetworks: len(tasks),
		ProxyNetworks: len(proxyNetworks),
		CleanNetworks: len(tasks) - len(proxyNetworks),
		TotalAssets:   len(validAssets),
		Duration:      time.Since(startTime).String(),
	}

	if err := r.writeReports(validAssets, proxyNetworks, summary); err != nil {
		return err
	}

	r.log.Info("report generated",
		zap.String("output_path", r.outputPath),
		zap.Int("valid_assets", len(validAssets)),
		zap.Int("proxy_networks", len(proxyNetworks)),
	)

	return nil
}

func (r *Reporter) writeReports(assets []ValidAsset, proxies []ProxyNetwork, summary ScanSummary) error {
	if err := os.MkdirAll(r.outputPath, 0755); err != nil {
		return err
	}

	switch r.format {
	case "json":
		return r.writeJSON(assets, proxies, summary)
	case "csv":
		return r.writeCSV(assets, proxies, summary)
	case "all":
		if err := r.writeCSV(assets, proxies, summary); err != nil {
			return err
		}
		return r.writeJSON(assets, proxies, summary)
	default:
		return r.writeCSV(assets, proxies, summary)
	}
}

func (r *Reporter) writeCSV(assets []ValidAsset, proxies []ProxyNetwork, summary ScanSummary) error {
	assetsFile, err := os.Create(filepath.Join(r.outputPath, "valid_assets.csv"))
	if err != nil {
		return err
	}
	defer assetsFile.Close()

	assetsWriter := csv.NewWriter(assetsFile)
	defer assetsWriter.Flush()

	if err := assetsWriter.Write([]string{"ip", "ttl", "rtt", "http_title", "network"}); err != nil {
		return err
	}

	for _, asset := range assets {
		record := []string{
			asset.IP,
			fmt.Sprintf("%d", asset.TTL),
			asset.RTT,
			asset.HTTPTitle,
			asset.Network,
		}
		if err := assetsWriter.Write(record); err != nil {
			return err
		}
	}

	proxiesFile, err := os.Create(filepath.Join(r.outputPath, "proxy_networks.csv"))
	if err != nil {
		return err
	}
	defer proxiesFile.Close()

	proxiesWriter := csv.NewWriter(proxiesFile)
	defer proxiesWriter.Flush()

	if err := proxiesWriter.Write([]string{"network", "reason", "confidence", "sample_ips"}); err != nil {
		return err
	}

	for _, proxy := range proxies {
		record := []string{
			proxy.Network,
			proxy.Reason,
			fmt.Sprintf("%.2f", proxy.Confidence),
			strings.Join(proxy.SampleIPs, ";"),
		}
		if err := proxiesWriter.Write(record); err != nil {
			return err
		}
	}

	summaryFile, err := os.Create(filepath.Join(r.outputPath, "scan_summary.csv"))
	if err != nil {
		return err
	}
	defer summaryFile.Close()

	summaryWriter := csv.NewWriter(summaryFile)
	defer summaryWriter.Flush()

	if err := summaryWriter.Write([]string{"metric", "value"}); err != nil {
		return err
	}

	summaryRecords := [][]string{
		{"scan_time", summary.ScanTime},
		{"target_cidr", summary.TargetCIDR},
		{"total_networks", fmt.Sprintf("%d", summary.TotalNetworks)},
		{"proxy_networks", fmt.Sprintf("%d", summary.ProxyNetworks)},
		{"clean_networks", fmt.Sprintf("%d", summary.CleanNetworks)},
		{"total_assets", fmt.Sprintf("%d", summary.TotalAssets)},
		{"duration", summary.Duration},
	}

	for _, record := range summaryRecords {
		if err := summaryWriter.Write(record); err != nil {
			return err
		}
	}

	return nil
}

func (r *Reporter) writeJSON(assets []ValidAsset, proxies []ProxyNetwork, summary ScanSummary) error {
	report := struct {
		Summary ScanSummary    `json:"summary"`
		Assets  []ValidAsset   `json:"valid_assets"`
		Proxies []ProxyNetwork `json:"proxy_networks"`
	}{
		Summary: summary,
		Assets:  assets,
		Proxies: proxies,
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(filepath.Join(r.outputPath, "report.json"), data, 0644)
}

func (r *Reporter) PrintSummary(summary ScanSummary) {
	fmt.Println("\n========== Scan Summary ==========")
	fmt.Printf("Scan Time:      %s\n", summary.ScanTime)
	fmt.Printf("Target CIDR:    %s\n", summary.TargetCIDR)
	fmt.Printf("Duration:       %s\n", summary.Duration)
	fmt.Printf("Total Networks: %d\n", summary.TotalNetworks)
	fmt.Printf("Proxy Networks: %d\n", summary.ProxyNetworks)
	fmt.Printf("Clean Networks: %d\n", summary.CleanNetworks)
	fmt.Printf("Valid Assets:   %d\n", summary.TotalAssets)
	fmt.Println("==================================")
}
