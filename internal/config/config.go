package config

import (
	"time"
)

type Config struct {
	TargetCIDR     string        `mapstructure:"target"`
	Workers        int           `mapstructure:"workers"`
	Timeout        time.Duration `mapstructure:"timeout"`
	RetryCount     int           `mapstructure:"retry"`
	ProbePorts     []int         `mapstructure:"ports"`
	SampleCount    int           `mapstructure:"sample-count"`
	AliveThreshold int           `mapstructure:"alive-threshold"`
	TTLThreshold   int           `mapstructure:"ttl-threshold"`
	OutputFormat   string        `mapstructure:"format"`
	OutputPath     string        `mapstructure:"output"`
	LogLevel       string        `mapstructure:"log-level"`
	ProbeHTTP      bool          `mapstructure:"probe-http"`
	ProbeHTTPS     bool          `mapstructure:"probe-https"`
	ProbeSSH       bool          `mapstructure:"probe-ssh"`
	MaxOpenFiles   int           `mapstructure:"max-open-files"`
}

func Default() *Config {
	return &Config{
		Workers:        50,
		Timeout:        2 * time.Second,
		RetryCount:     2,
		ProbePorts:     []int{80, 443, 22},
		SampleCount:    5,
		AliveThreshold: 240,
		TTLThreshold:   1,
		OutputFormat:   "csv",
		OutputPath:     ".",
		LogLevel:       "info",
		ProbeHTTP:      true,
		ProbeHTTPS:     true,
		ProbeSSH:       false,
		MaxOpenFiles:   1024,
	}
}

func (c *Config) Validate() error {
	return nil
}
