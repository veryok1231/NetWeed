# NetWeed - Network Proxy Detector

NetWeed 是一个网络代答排查工具，用于检测内网中存在设备代答（Proxy Response）的网段。在资产梳理过程中，某些安全设备（如防火墙、态势感知设备）会对整个网段的扫描请求进行代答，导致扫描结果中出现大量虚假存活的 IP 地址。NetWeed 通过多种技术手段识别这些代答网段，帮助用户过滤虚假资产，提高资产梳理的准确性。

## 功能特性

- **黑洞抽样预检**: 快速识别明显的代答网段，节省扫描资源
- **TTL 聚合分析**: 通过 TTL 值的一致性识别代答设备
- **IPID 序列分析**: 检测 IPID 连续递增特征，识别来自同一操作系统的代答
- **应用层指纹比对**: HTTP/HTTPS/SSH 指纹一致性检测
- **多维度综合研判**: 综合多个维度分析结果，提高判定准确性
- **Pipeline 并发架构**: 高效并发扫描，支持大规模网络

## 安装

### 从源码编译

```bash
# 克隆仓库
git clone https://github.com/netweed/netweed.git
cd netweed

# 编译
go build -o bin/netweed ./cmd/netweed/
```

### 依赖要求

- Go 1.21+
- Linux/macOS/Windows

## 使用方法

### 基本用法

```bash
# 扫描单个 /24 网络 (需要 root 权限)
sudo ./netweed scan --target 192.168.1.0/24

# 扫描大网段
sudo ./netweed scan --target 10.0.0.0/16 --workers 100

# 指定输出格式和路径
sudo ./netweed scan --target 172.16.0.0/12 --format json --output ./results
```

### 权限要求

NetWeed 需要 root/管理员权限来发送原始 ICMP 数据包：

- **Linux**: 使用 `sudo` 运行
- **Windows**: 以管理员身份运行
- **macOS**: 使用 `sudo` 运行

### 命令行参数

| 参数 | 简写 | 默认值 | 说明 |
|------|------|--------|------|
| `--target` | `-t` | (必填) | 目标 CIDR 网段 |
| `--workers` | `-w` | 50 | 并发工作线程数 |
| `--timeout` | | 2s | 探测超时时间 |
| `--retry` | | 2 | 重试次数 |
| `--ports` | | 80,443,22 | 应用层探测端口 |
| `--sample-count` | | 5 | 黑洞抽样 IP 数量 |
| `--alive-threshold` | | 240 | 存活率阈值 |
| `--format` | `-f` | csv | 输出格式 (csv, json, all) |
| `--output` | `-o` | . | 输出目录 |
| `--probe-http` | | true | 启用 HTTP 探测 |
| `--probe-https` | | true | 启用 HTTPS 探测 |
| `--probe-ssh` | | false | 启用 SSH 探测 |
| `--log-level` | | info | 日志级别 (debug, info, warn, error) |

## 检测原理

### 1. 黑洞抽样预检

对通常不分配的 IP 地址进行探测。如果这些"冷门 IP"全部存活，大概率是被整体劫持的网段。

### 2. TTL 聚合分析

不同操作系统的默认 TTL 值不同：
- Windows: 128
- Linux: 64
- 网络设备: 255

真实网段中通常会有混合设备，TTL 值呈现多样性。代答设备的 TTL 值通常完全一致。

### 3. IPID 序列分析

真实网络中不同主机的 IPID 是独立生成的。如果是同一代答设备响应，IPID 会呈现连续递增特征。

### 4. 应用层指纹比对

代答设备返回的 HTTP Title、SSH Banner、SSL 证书指纹通常千篇一律。

## 输出文件

扫描完成后会生成以下文件：

```
output/
├── valid_assets.csv      # 过滤后的真实存活 IP
├── proxy_networks.csv    # 被判定为代答的网段
├── scan_summary.csv      # 扫描统计摘要
└── report.json           # JSON 格式完整报告 (当 --format json 时)
```

### valid_assets.csv 示例

```csv
ip,ttl,rtt,http_title,network
192.168.1.1,64,1.2ms,Welcome,192.168.1.0/24
192.168.1.10,128,0.8ms,Admin Panel,192.168.1.0/24
```

### proxy_networks.csv 示例

```csv
network,reason,confidence,sample_ips
192.168.2.0/24,blackhole_sampling: all sampled IPs responded,0.95,192.168.2.137;192.168.2.199
192.168.3.0/24,high_alive_rate (252/254) with identical TTL (64),0.85,
```

## 项目结构

```
netweed/
├── cmd/
│   ├── root.go            # 命令行入口
│   └── netweed/
│       └── main.go        # 主程序
├── internal/
│   ├── analyzer/          # 特征分析器
│   ├── config/            # 配置模块
│   ├── dispatcher/        # 任务调度器
│   ├── errors/            # 错误处理
│   ├── models/            # 数据模型
│   ├── packet/            # 数据包引擎
│   ├── probe/             # 应用层探针
│   ├── reporter/          # 报告生成器
│   └── sampler/           # 预检抽样器
├── pkg/
│   └── logger/            # 日志模块
└── go.mod
```

## 开发

```bash
# 运行测试
go test ./...

# 编译
go build -o bin/netweed ./cmd/netweed/
```

## 许可证

MIT License
