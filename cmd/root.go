package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/netweed/netweed/internal/config"
	"github.com/netweed/netweed/internal/dispatcher"
	"github.com/netweed/netweed/internal/models"
	"github.com/netweed/netweed/internal/reporter"
	"github.com/netweed/netweed/pkg/logger"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"go.uber.org/zap"
)

var (
	cfgFile string
	version = "1.0.0"
)

var rootCmd = &cobra.Command{
	Use:   "netweed",
	Short: "NetWeed - Network Proxy Detector",
	Long: `NetWeed is a network proxy detector tool that identifies proxy response 
behavior in internal networks. It helps security teams filter out fake assets 
during network asset discovery by detecting devices that proxy scan responses.

Examples:
  # Scan a single /24 network
  netweed scan --target 192.168.1.0/24

  # Scan a larger network with custom workers
  netweed scan --target 10.0.0.0/16 --workers 100

  # Scan with JSON output
  netweed scan --target 172.16.0.0/12 --format json --output ./results`,
}

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan network for proxy responses",
	Long: `Scan the specified network CIDR to detect proxy response behavior.
This command performs multi-dimensional analysis including TTL clustering,
IPID sequence analysis, blackhole sampling, and application fingerprint comparison.`,
	RunE: runScan,
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the version number",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("NetWeed version %s\n", version)
	},
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func init() {
	cobra.OnInitialize(initConfig)

	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file (default is $HOME/.netweed.yaml)")
	rootCmd.PersistentFlags().String("log-level", "info", "log level (debug, info, warn, error)")

	scanCmd.Flags().StringP("target", "t", "", "target CIDR to scan (required)")
	scanCmd.Flags().IntP("workers", "w", 50, "number of concurrent workers")
	scanCmd.Flags().Duration("timeout", 2*time.Second, "probe timeout duration")
	scanCmd.Flags().Int("retry", 2, "number of retry attempts")
	scanCmd.Flags().IntSlice("ports", []int{80, 443, 22}, "ports to probe for fingerprinting")
	scanCmd.Flags().Int("sample-count", 5, "number of IPs to sample in blackhole detection")
	scanCmd.Flags().Int("alive-threshold", 240, "threshold for high alive rate detection")
	scanCmd.Flags().Int("ttl-threshold", 1, "threshold for unique TTL count")
	scanCmd.Flags().StringP("format", "f", "csv", "output format (csv, json, all)")
	scanCmd.Flags().StringP("output", "o", ".", "output directory path")
	scanCmd.Flags().Bool("probe-http", true, "enable HTTP probing")
	scanCmd.Flags().Bool("probe-https", true, "enable HTTPS probing")
	scanCmd.Flags().Bool("probe-ssh", false, "enable SSH probing")

	scanCmd.MarkFlagRequired("target")

	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(versionCmd)

	viper.BindPFlag("log-level", rootCmd.PersistentFlags().Lookup("log-level"))
	viper.BindPFlag("target", scanCmd.Flags().Lookup("target"))
	viper.BindPFlag("workers", scanCmd.Flags().Lookup("workers"))
	viper.BindPFlag("timeout", scanCmd.Flags().Lookup("timeout"))
	viper.BindPFlag("retry", scanCmd.Flags().Lookup("retry"))
	viper.BindPFlag("ports", scanCmd.Flags().Lookup("ports"))
	viper.BindPFlag("sample-count", scanCmd.Flags().Lookup("sample-count"))
	viper.BindPFlag("alive-threshold", scanCmd.Flags().Lookup("alive-threshold"))
	viper.BindPFlag("ttl-threshold", scanCmd.Flags().Lookup("ttl-threshold"))
	viper.BindPFlag("format", scanCmd.Flags().Lookup("format"))
	viper.BindPFlag("output", scanCmd.Flags().Lookup("output"))
	viper.BindPFlag("probe-http", scanCmd.Flags().Lookup("probe-http"))
	viper.BindPFlag("probe-https", scanCmd.Flags().Lookup("probe-https"))
	viper.BindPFlag("probe-ssh", scanCmd.Flags().Lookup("probe-ssh"))
}

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		home, err := os.UserHomeDir()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}

		viper.AddConfigPath(home)
		viper.SetConfigType("yaml")
		viper.SetConfigName(".netweed")
	}

	viper.AutomaticEnv()

	if err := viper.ReadInConfig(); err == nil {
		fmt.Fprintln(os.Stderr, "Using config file:", viper.ConfigFileUsed())
	}
}

func runScan(cmd *cobra.Command, args []string) error {
	if err := checkRootPermission(); err != nil {
		return fmt.Errorf("permission check failed: %w\n\nNetWeed requires root/administrator privileges to send raw ICMP packets.\nOn Linux: run with sudo\nOn Windows: run as Administrator\nOn macOS: run with sudo", err)
	}

	cfg := config.Default()

	if err := viper.Unmarshal(cfg); err != nil {
		return fmt.Errorf("failed to unmarshal config: %w", err)
	}

	log := logger.InitLogger(cfg.LogLevel)
	defer logger.Sync()

	log.Info("starting NetWeed scan",
		zap.String("target", cfg.TargetCIDR),
		zap.Int("workers", cfg.Workers),
		zap.Duration("timeout", cfg.Timeout),
	)

	disp := dispatcher.NewDispatcher(cfg)

	if err := disp.Start(); err != nil {
		log.Fatal("failed to start dispatcher", zap.Error(err))
	}
	defer disp.Stop()

	tasks, err := disp.GenerateTasks(cfg.TargetCIDR)
	if err != nil {
		return fmt.Errorf("failed to generate tasks: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	setupGracefulShutdown(cancel, log)

	startTime := time.Now()

	go disp.Submit(tasks)

	completedTasks := make([]*models.Task, 0, len(tasks))
	for len(completedTasks) < len(tasks) {
		select {
		case <-ctx.Done():
			log.Info("scan interrupted, saving partial results...")
			break
		case task, ok := <-disp.Results():
			if !ok {
				break
			}
			completedTasks = append(completedTasks, task)
			printProgress(disp.GetProgress(), len(tasks))
		}
	}

	fmt.Println()

	if err := disp.GetReporter().Generate(completedTasks, startTime); err != nil {
		return fmt.Errorf("failed to generate report: %w", err)
	}

	progress := disp.GetProgress()
	summary := reporter.ScanSummary{
		ScanTime:      startTime.Format(time.RFC3339),
		TargetCIDR:    cfg.TargetCIDR,
		TotalNetworks: int(progress.Total),
		ProxyNetworks: int(progress.ProxyFound),
		CleanNetworks: int(progress.CleanFound),
		TotalAssets:   0,
		Duration:      time.Since(startTime).String(),
	}
	disp.GetReporter().PrintSummary(summary)

	log.Info("scan completed successfully")

	return nil
}

func setupGracefulShutdown(cancel context.CancelFunc, log *zap.Logger) {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-sigChan
		log.Info("received interrupt signal, gracefully shutting down...")
		cancel()
	}()
}

func printProgress(progress dispatcher.Progress, total int) {
	percent := float64(progress.Completed) / float64(total) * 100
	fmt.Printf("\rProgress: %d/%d (%.1f%%) | Proxy: %d | Clean: %d",
		progress.Completed, total, percent,
		progress.ProxyFound, progress.CleanFound)
}

func checkRootPermission() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges required (current uid: %d)", os.Geteuid())
	}
	return nil
}
