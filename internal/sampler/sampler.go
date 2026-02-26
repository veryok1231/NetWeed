package sampler

import (
	"context"
	"math/rand"
	"net/netip"

	"github.com/netweed/netweed/internal/config"
	"github.com/netweed/netweed/internal/models"
	"github.com/netweed/netweed/internal/packet"
	"github.com/netweed/netweed/pkg/logger"
	"go.uber.org/zap"
)

type Sampler struct {
	config    *config.Config
	packetEng *packet.Engine
	log       *zap.Logger
}

func NewSampler(cfg *config.Config, packetEng *packet.Engine) *Sampler {
	return &Sampler{
		config:    cfg,
		packetEng: packetEng,
		log:       logger.GetLogger(),
	}
}

func (s *Sampler) Sample(ctx context.Context, task *models.Task) (*models.SampleResult, error) {
	task.Status = models.StatusSampling

	blackholeIPs := s.generateBlackholeIPs(task.Network, s.config.SampleCount)
	s.log.Debug("generated blackhole IPs for sampling",
		zap.String("task_id", task.ID),
		zap.Int("count", len(blackholeIPs)),
	)

	results := make(chan *packet.PacketResult, len(blackholeIPs))
	go s.packetEng.SendBatch(ctx, blackholeIPs, results)

	aliveIPs := make([]netip.Addr, 0)
	for i := 0; i < len(blackholeIPs); i++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case result := <-results:
			if result.Alive {
				aliveIPs = append(aliveIPs, result.IP)
			}
		}
	}

	allAlive := len(aliveIPs) == len(blackholeIPs)

	s.log.Info("sampling completed",
		zap.String("task_id", task.ID),
		zap.Int("sampled", len(blackholeIPs)),
		zap.Int("alive", len(aliveIPs)),
		zap.Bool("all_alive", allAlive),
	)

	return &models.SampleResult{
		TaskID:   task.ID,
		AliveIPs: aliveIPs,
		AllAlive: allAlive,
	}, nil
}

func (s *Sampler) generateBlackholeIPs(network netip.Prefix, count int) []netip.Addr {
	ips := make([]netip.Addr, 0, count)
	rand.New(rand.NewSource(42))

	usedPositions := make(map[int]bool)
	baseIP := network.Addr()

	for len(ips) < count {
		position := rand.Intn(254) + 1

		if usedPositions[position] {
			continue
		}
		usedPositions[position] = true

		if position == 0 || position == 255 {
			continue
		}

		ip := baseIP.Next()
		for i := 1; i < position; i++ {
			ip = ip.Next()
		}

		if network.Contains(ip) {
			ips = append(ips, ip)
		}
	}

	return ips
}
