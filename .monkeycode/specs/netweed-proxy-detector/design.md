# NetWeed - Network Proxy Detector

Feature Name: netweed-proxy-detector
Updated: 2026-02-26

## Description

NetWeed 是一个基于 Go 语言开发的网络代答排查工具，采用 Pipeline 架构设计，通过多种技术手段（TTL 聚合分析、IPID 序列分析、黑洞抽样、应用层指纹比对）识别内网中存在设备代答的网段。工具支持大规模并发扫描，能够高效地过滤虚假资产，提高资产梳理的准确性。

## Architecture

### 整体架构

NetWeed 采用基于 Channel 的 Pipeline 数据流架构，将扫描流程分解为多个独立的处理阶段：

```mermaid
graph LR
    A[Input Parser] --> B[Dispatcher]
    B --> C[Pre-flight Sampler]
    C --> D{Black-hole Check}
    D -->|High Risk| E[Reporter]
    D -->|Normal| F[Packet Engine]
    F --> G[App-layer Probe]
    G --> H[Analyzer]
    H --> E
```

### 数据流架构

```mermaid
graph TB
    subgraph Stage1[阶段1: 输入与调度]
        A[CLI Parser] --> B[Task Generator]
        B --> C[Job Channel]
    end

    subgraph Stage2[阶段2: 预检抽样]
        C --> D[Worker Pool]
        D --> E[Sampler]
        E --> F{All Alive?}
    end

    subgraph Stage3[阶段3: 深度探测]
        F -->|No| G[ICMP Scanner]
        G --> H[TCP Scanner]
        H --> I[HTTP/TLS Probe]
    end

    subgraph Stage4[阶段4: 特征分析]
        F -->|Yes| J[Mark as Proxy]
        I --> K[TTL Analyzer]
        K --> L[IPID Analyzer]
        L --> M[Fingerprint Matcher]
    end

    subgraph Stage5[阶段5: 结果输出]
        J --> N[Result Channel]
        M --> N
        N --> O[Reporter]
        O --> P[CSV/JSON Output]
    end
```

### 模块依赖关系

```mermaid
graph TD
    A[cmd/root.go] --> B[internal/dispatcher]
    A --> C[internal/config]
    B --> D[internal/sampler]
    B --> E[internal/scanner]
    E --> F[internal/packet]
    E --> G[internal/probe]
    B --> H[internal/analyzer]
    H --> I[internal/reporter]
    A --> J[pkg/logger]
    A --> K[pkg/utils]
```

## Components and Interfaces

### 1. 配置模块 (internal/config)

负责解析命令行参数和配置文件，提供全局配置访问。

```go
type Config struct {
    TargetCIDR      string
    Workers         int
    Timeout         time.Duration
    RetryCount      int
    ProbePorts      []int
    SampleCount     int
    AliveThreshold  int
    OutputFormat    string
    OutputPath      string
    LogLevel        string
}

func LoadConfig() (*Config, error)
```

### 2. 任务调度器 (internal/dispatcher)

负责将大网段拆分为 /24 子网任务，并管理 Worker Pool。

```go
type Task struct {
    ID        string
    Network   netip.Prefix
    Status    TaskStatus
    Results   []IPResult
    Verdict   Verdict
}

type Dispatcher struct {
    config     *config.Config
    taskChan   chan *Task
    resultChan chan *Task
    workerPool *WorkerPool
}

func (d *Dispatcher) Start() error
func (d *Dispatcher) Stop()
func (d *Dispatcher) generateTasks(cidr string) ([]*Task, error)
```

### 3. 预检抽样器 (internal/sampler)

实现黑洞抽样预检逻辑，快速识别高危代答网段。

```go
type Sampler struct {
    config     *config.Config
    packetEng  *packet.Engine
}

type SampleResult struct {
    TaskID    string
    AliveIPs  []netip.Addr
    AllAlive  bool
}

func (s *Sampler) Sample(task *Task) (*SampleResult, error)
func (s *Sampler) generateBlackholeIPs(network netip.Prefix, count int) []netip.Addr
```

### 4. 数据包引擎 (internal/packet)

负责构造和发送原始网络数据包，提取 TTL 和 IPID 特征。

```go
type Engine struct {
    iface     *net.Interface
    srcIP     netip.Addr
    timeout   time.Duration
}

type PacketResult struct {
    IP       netip.Addr
    Alive    bool
    TTL      int
    IPID     uint16
    RTT      time.Duration
}

func (e *Engine) SendICMP(ip netip.Addr) (*PacketResult, error)
func (e *Engine) SendTCP(ip netip.Addr, port int) (*PacketResult, error)
func (e *Engine) SendBatch(ips []netip.Addr, results chan<- *PacketResult)
```

### 5. 应用层探针 (internal/probe)

负责提取 HTTP、HTTPS、SSH 等应用层指纹。

```go
type Probe struct {
    timeout   time.Duration
    httpClient *http.Client
}

type ProbeResult struct {
    IP          netip.Addr
    Port        int
    HTTPTitle   string
    HTTPHash    string
    CertHash    string
    SSHBanner   string
    Error       error
}

func (p *Probe) ProbeHTTP(ip netip.Addr, port int) (*ProbeResult, error)
func (p *Probe) ProbeHTTPS(ip netip.Addr, port int) (*ProbeResult, error)
func (p *Probe) ProbeSSH(ip netip.Addr, port int) (*ProbeResult, error)
func (p *Probe) calculateHash(data []byte) string
```

### 6. 特征分析器 (internal/analyzer)

负责 TTL 聚合分析、IPID 序列分析和综合研判。

```go
type Analyzer struct {
    config *config.Config
}

type AnalysisResult struct {
    TaskID           string
    AliveCount       int
    AliveRate        float64
    UniqueTTLs       []int
    TTLVariance      float64
    IPIDSequential   bool
    UniqueHTTPHashes int
    UniqueCertHashes int
    IsProxy          bool
    ProxyReason      string
    Confidence       float64
}

func (a *Analyzer) Analyze(task *Task) (*AnalysisResult, error)
func (a *Analyzer) analyzeTTL(results []IPResult) (int, float64)
func (a *Analyzer) analyzeIPID(results []IPResult) bool
func (a *Analyzer) analyzeFingerprint(results []IPResult) (int, int)
func (a *Analyzer) calculateVerdict(analysis *AnalysisResult) (bool, string, float64)
```

### 7. 报告生成器 (internal/reporter)

负责生成 CSV 和 JSON 格式的扫描报告。

```go
type Reporter struct {
    outputPath string
    format     string
}

type ValidAsset struct {
    IP       string
    TTL      int
    RTT      time.Duration
    HTTPTitle string
}

type ProxyNetwork struct {
    Network     string
    Reason      string
    Confidence  float64
    SampleIPs   []string
}

func (r *Reporter) Generate(tasks []*Task) error
func (r *Reporter) writeCSV(assets []ValidAsset, proxies []ProxyNetwork) error
func (r *Reporter) writeJSON(assets []ValidAsset, proxies []ProxyNetwork) error
```

### 8. 日志模块 (pkg/logger)

提供结构化日志功能。

```go
func InitLogger(level string) *zap.Logger
func WithContext(ctx context.Context, logger *zap.Logger) *zap.Logger
```

## Data Models

### 核心数据结构

```go
type TaskStatus int

const (
    StatusPending TaskStatus = iota
    StatusSampling
    StatusScanning
    StatusAnalyzing
    StatusCompleted
    StatusFailed
)

type Verdict string

const (
    VerdictClean  Verdict = "clean"
    VerdictProxy  Verdict = "proxy"
    VerdictSuspicious Verdict = "suspicious"
)

type IPResult struct {
    IP         netip.Addr
    Alive      bool
    TTL        int
    IPID       uint16
    RTT        time.Duration
    HTTPHash   string
    CertHash   string
    SSHBanner  string
    HTTPTitle  string
}

type Task struct {
    ID          string
    Network     netip.Prefix
    Status      TaskStatus
    Sample      *SampleResult
    IPResults   []IPResult
    Analysis    *AnalysisResult
    Verdict     Verdict
    StartTime   time.Time
    EndTime     time.Time
    Error       error
}
```

### 配置数据结构

```go
type Config struct {
    TargetCIDR      string        `mapstructure:"target"`
    Workers         int           `mapstructure:"workers"`
    Timeout         time.Duration `mapstructure:"timeout"`
    RetryCount      int           `mapstructure:"retry"`
    ProbePorts      []int         `mapstructure:"ports"`
    SampleCount     int           `mapstructure:"sample-count"`
    AliveThreshold  int           `mapstructure:"alive-threshold"`
    TTLThreshold    int           `mapstructure:"ttl-threshold"`
    OutputFormat    string        `mapstructure:"format"`
    OutputPath      string        `mapstructure:"output"`
    LogLevel        string        `mapstructure:"log-level"`
    ProbeHTTP       bool          `mapstructure:"probe-http"`
    ProbeHTTPS      bool          `mapstructure:"probe-https"`
    ProbeSSH        bool          `mapstructure:"probe-ssh"`
}
```

## Correctness Properties

### 不变式约束

1. **任务唯一性**: 每个 /24 子网只生成一个 Task 实例
2. **状态一致性**: Task 状态转换必须遵循定义的状态机
3. **结果完整性**: 所有存活 IP 必须有 TTL 记录
4. **并发安全**: 所有共享数据结构必须通过 Channel 或互斥锁保护
5. **资源释放**: 所有网络连接和文件句柄必须正确关闭

### 判断规则

```
代答判定条件:
IF (存活IP数 >= AliveThreshold) AND (TTL唯一数 == 1 OR HTTP哈希唯一数 == 1 OR 证书哈希唯一数 == 1)
THEN 判定为代答网段

高危判定条件:
IF 黑洞抽样全数存活
THEN 直接判定为高危代答网段
```

### 阈值配置

| 参数 | 默认值 | 说明 |
|------|--------|------|
| AliveThreshold | 240 | 触发代答检测的存活 IP 数量阈值 |
| SampleCount | 5 | 黑洞抽样 IP 数量 |
| TTLThreshold | 1 | TTL 唯一值数量的代答阈值 |
| Timeout | 2s | 探测超时时间 |
| RetryCount | 2 | 探测重试次数 |

## Error Handling

### 错误类型定义

```go
type ErrorCode int

const (
    ErrInvalidCIDR ErrorCode = iota + 1
    ErrPermissionDenied
    ErrNetworkInterface
    ErrTimeout
    ErrTooManyOpenFiles
    ErrInvalidConfig
)

type NetWeedError struct {
    Code    ErrorCode
    Message string
    Cause   error
}

func (e *NetWeedError) Error() string
```

### 错误处理策略

1. **权限错误**: 检测到权限不足时，立即退出并提示用户使用 root/管理员权限
2. **网络接口错误**: 提示用户检查网络配置，尝试自动选择可用接口
3. **超时错误**: 记录日志并标记 IP 为不可达，继续处理其他任务
4. **资源限制错误**: 动态调整并发数，必要时暂停并等待资源释放

### 优雅关闭

```go
func setupGracefulShutdown(cancel context.CancelFunc) {
    sigChan := make(chan os.Signal, 1)
    signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
    
    go func() {
        <-sigChan
        logger.Info("Received interrupt signal, gracefully shutting down...")
        cancel()
    }()
}
```

## Test Strategy

### 单元测试

1. **配置解析测试**: 验证命令行参数和配置文件的正确解析
2. **网段拆分测试**: 验证 CIDR 到 /24 子网的正确拆分
3. **黑洞 IP 生成测试**: 验证随机黑洞 IP 的正确生成
4. **TTL 分析测试**: 验证 TTL 聚合和方差计算的正确性
5. **IPID 分析测试**: 验证 IPID 序列分析的正确性
6. **指纹哈希测试**: 验证 HTTP/证书指纹哈希的计算

### 集成测试

1. **端到端测试**: 使用模拟的代答环境验证完整流程
2. **并发测试**: 验证 Worker Pool 的正确并发控制
3. **资源限制测试**: 验证在高并发下的资源管理

### 测试覆盖率目标

- 核心模块: >= 80%
- 工具函数: >= 90%
- 整体覆盖率: >= 70%

## Implementation Notes

### 依赖库

```
github.com/google/gopacket - 原始数据包构造和解析
github.com/spf13/cobra - 命令行框架
github.com/spf13/viper - 配置管理
go.uber.org/zap - 高性能日志库
```

### 权限要求

- Linux: 需要 root 权限（CAP_NET_RAW capability）
- Windows: 需要管理员权限
- macOS: 需要 root 权限

### 性能考虑

1. 使用 sync.Pool 复用数据包缓冲区
2. 使用非阻塞 Channel 防止 goroutine 泄漏
3. 实现批量发送减少系统调用开销
4. 使用 context 实现超时控制

## References

[^1]: (RFC 792) - Internet Control Message Protocol
[^2]: (RFC 793) - Transmission Control Protocol
[^3]: (gopacket) - https://github.com/google/gopacket
