package dispatcher

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netweed/netweed/internal/analyzer"
	"github.com/netweed/netweed/internal/config"
	"github.com/netweed/netweed/internal/models"
	"github.com/netweed/netweed/internal/packet"
	"github.com/netweed/netweed/internal/probe"
	"github.com/netweed/netweed/internal/reporter"
	"github.com/netweed/netweed/internal/sampler"
	"github.com/netweed/netweed/pkg/logger"
	"go.uber.org/zap"
)

type Progress struct {
	Total      int32
	Completed  int32
	ProxyFound int32
	CleanFound int32
	StartTime  time.Time
}

type Dispatcher struct {
	config     *config.Config
	taskChan   chan *models.Task
	resultChan chan *models.Task
	workers    int
	log        *zap.Logger

	engine   *packet.Engine
	sampler  *sampler.Sampler
	probe    *probe.Probe
	analyzer *analyzer.Analyzer
	reporter *reporter.Reporter

	progress *Progress
	wg       sync.WaitGroup
	ctx      context.Context
	cancel   context.CancelFunc
}

func NewDispatcher(cfg *config.Config) *Dispatcher {
	ctx, cancel := context.WithCancel(context.Background())
	return &Dispatcher{
		config:     cfg,
		taskChan:   make(chan *models.Task, cfg.Workers*2),
		resultChan: make(chan *models.Task, cfg.Workers*2),
		workers:    cfg.Workers,
		log:        logger.GetLogger(),
		progress: &Progress{
			StartTime: time.Now(),
		},
		ctx:    ctx,
		cancel: cancel,
	}
}

func (d *Dispatcher) Start() error {
	engine, err := packet.NewEngine(d.config.Timeout, d.config.RetryCount)
	if err != nil {
		return err
	}
	d.engine = engine

	d.sampler = sampler.NewSampler(d.config, d.engine)
	d.probe = probe.NewProbe(d.config)
	d.analyzer = analyzer.NewAnalyzer(d.config)
	d.reporter = reporter.NewReporter(d.config)

	d.log.Info("dispatcher started",
		zap.Int("workers", d.workers),
		zap.Duration("timeout", d.config.Timeout),
	)

	for i := 0; i < d.workers; i++ {
		d.wg.Add(1)
		go d.worker(i)
	}

	return nil
}

func (d *Dispatcher) Stop() {
	d.cancel()
	close(d.taskChan)
	d.wg.Wait()

	if d.engine != nil {
		d.engine.Close()
	}

	close(d.resultChan)
	d.log.Info("dispatcher stopped")
}

func (d *Dispatcher) worker(id int) {
	defer d.wg.Done()

	for {
		select {
		case <-d.ctx.Done():
			return
		case task, ok := <-d.taskChan:
			if !ok {
				return
			}
			d.processTask(task)
			d.resultChan <- task
		}
	}
}

func (d *Dispatcher) processTask(task *models.Task) {
	task.StartTime = time.Now()
	task.Status = models.StatusSampling

	sampleResult, err := d.sampler.Sample(d.ctx, task)
	if err != nil {
		task.Error = err
		task.Status = models.StatusFailed
		task.Verdict = models.VerdictClean
		return
	}
	task.Sample = sampleResult

	if sampleResult.AllAlive {
		task.Verdict = models.VerdictProxy
		task.Analysis = &models.AnalysisResult{
			TaskID:      task.ID,
			IsProxy:     true,
			ProxyReason: "blackhole_sampling: all sampled IPs responded",
			Confidence:  0.95,
		}
		task.Status = models.StatusCompleted
		task.EndTime = time.Now()
		atomic.AddInt32(&d.progress.ProxyFound, 1)
		atomic.AddInt32(&d.progress.Completed, 1)
		d.log.Info("task completed - proxy detected via sampling",
			zap.String("task_id", task.ID),
			zap.String("network", task.Network.String()),
		)
		return
	}

	task.Status = models.StatusScanning
	d.scanNetwork(task)

	if len(task.IPResults) > 0 {
		task.Analysis = d.analyzer.Analyze(task)
		if task.Analysis.IsProxy {
			task.Verdict = models.VerdictProxy
			atomic.AddInt32(&d.progress.ProxyFound, 1)
		} else {
			task.Verdict = models.VerdictClean
			atomic.AddInt32(&d.progress.CleanFound, 1)
		}
	} else {
		task.Verdict = models.VerdictClean
		task.Analysis = &models.AnalysisResult{
			TaskID:     task.ID,
			AliveCount: 0,
			IsProxy:    false,
		}
		atomic.AddInt32(&d.progress.CleanFound, 1)
	}

	task.Status = models.StatusCompleted
	task.EndTime = time.Now()
	atomic.AddInt32(&d.progress.Completed, 1)

	d.log.Info("task completed",
		zap.String("task_id", task.ID),
		zap.String("network", task.Network.String()),
		zap.String("verdict", string(task.Verdict)),
		zap.Int("alive_count", task.Analysis.AliveCount),
	)
}

func (d *Dispatcher) scanNetwork(task *models.Task) {
	ips := d.generateAllIPs(task.Network)
	resultsChan := make(chan *packet.PacketResult, len(ips))

	go d.engine.SendBatch(d.ctx, ips, resultsChan)

	task.IPResults = make([]models.IPResult, 0)
	for i := 0; i < len(ips); i++ {
		select {
		case <-d.ctx.Done():
			return
		case result := <-resultsChan:
			if result.Alive {
				ipResult := models.IPResult{
					IP:    result.IP,
					Alive: true,
					TTL:   result.TTL,
					IPID:  result.IPID,
					RTT:   result.RTT,
				}

				if d.config.ProbeHTTP || d.config.ProbeHTTPS || d.config.ProbeSSH {
					probeResult := d.probe.ProbeAll(d.ctx, result.IP, d.config)
					ipResult.HTTPHash = probeResult.HTTPHash
					ipResult.CertHash = probeResult.CertHash
					ipResult.SSHBanner = probeResult.SSHBanner
					ipResult.HTTPTitle = probeResult.HTTPTitle
				}

				task.IPResults = append(task.IPResults, ipResult)
			}
		}
	}
}

func (d *Dispatcher) generateAllIPs(network netip.Prefix) []netip.Addr {
	ips := make([]netip.Addr, 0, 254)
	baseIP := network.Addr()

	for i := 0; i < 256; i++ {
		if i == 0 || i == 255 {
			baseIP = baseIP.Next()
			continue
		}

		if network.Contains(baseIP) {
			ips = append(ips, baseIP)
		}
		baseIP = baseIP.Next()
	}

	return ips
}

func (d *Dispatcher) GenerateTasks(cidr string) ([]*models.Task, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR: %w", err)
	}

	tasks := make([]*models.Task, 0)
	taskID := 0

	for prefix.IsValid() {
		bits := prefix.Bits()
		if bits >= 24 {
			taskID++
			task := models.NewTask(fmt.Sprintf("task-%04d", taskID), prefix)
			tasks = append(tasks, task)
			break
		}

		for i := 0; i < 256; i++ {
			subnet := prefix.Addr().AsSlice()
			if len(subnet) == 4 {
				if bits <= 8 {
					for j := 0; j < 256; j++ {
						for k := 0; k < 256; k++ {
							ipBytes := []byte{subnet[0], byte(j), byte(k), 0}
							ip, ok := netip.AddrFromSlice(ipBytes)
							if ok {
								taskID++
								task := models.NewTask(fmt.Sprintf("task-%04d", taskID), netip.PrefixFrom(ip, 24))
								tasks = append(tasks, task)
							}
						}
					}
				} else if bits <= 16 {
					ipBytes := []byte{subnet[0], subnet[1], byte(i), 0}
					ip, ok := netip.AddrFromSlice(ipBytes)
					if ok {
						taskID++
						task := models.NewTask(fmt.Sprintf("task-%04d", taskID), netip.PrefixFrom(ip, 24))
						tasks = append(tasks, task)
					}
				}
			}
		}
		break
	}

	d.progress.Total = int32(len(tasks))
	d.log.Info("tasks generated", zap.Int("count", len(tasks)))

	return tasks, nil
}

func (d *Dispatcher) Submit(tasks []*models.Task) {
	for _, task := range tasks {
		select {
		case <-d.ctx.Done():
			return
		case d.taskChan <- task:
		}
	}
}

func (d *Dispatcher) Results() <-chan *models.Task {
	return d.resultChan
}

func (d *Dispatcher) GetProgress() Progress {
	return Progress{
		Total:      d.progress.Total,
		Completed:  atomic.LoadInt32(&d.progress.Completed),
		ProxyFound: atomic.LoadInt32(&d.progress.ProxyFound),
		CleanFound: atomic.LoadInt32(&d.progress.CleanFound),
		StartTime:  d.progress.StartTime,
	}
}

func (d *Dispatcher) GetReporter() *reporter.Reporter {
	return d.reporter
}

func (d *Dispatcher) Cancel() {
	d.cancel()
}
