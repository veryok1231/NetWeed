# Requirements Document: NetWeed - Network Proxy Detector

## Introduction

NetWeed 是一个网络代答排查工具，用于检测内网中存在设备代答（Proxy Response）的网段。在资产梳理过程中，某些安全设备（如防火墙、态势感知设备）会对整个网段的扫描请求进行代答，导致扫描结果中出现大量虚假存活的 IP 地址。NetWeed 通过多种技术手段识别这些代答网段，帮助用户过滤虚假资产，提高资产梳理的准确性。

## Glossary

- **代答 (Proxy Response)**: 安全设备代替目标 IP 响应扫描请求的行为
- **TTL (Time to Live)**: IP 数据包头部字段，用于限制数据包在网络中的跳数
- **IPID (IP Identification)**: IP 数据包头部字段，用于标识和重组分片数据包
- **黑洞抽样 (Black-hole Sampling)**: 对通常不分配的 IP 地址进行探测的方法
- **C 段 (/24 子网)**: 包含 256 个 IP 地址的子网，通常用于内网规划
- **Worker Pool**: 预先创建的一组工作协程，用于并发处理任务
- **Pipeline**: 数据流水线架构，将处理流程分解为多个阶段的串行处理

## Requirements

### Requirement 1: 网段解析与任务调度

**User Story:** AS 安全运维人员, I want 输入大网段自动拆分为 C 段任务, so that 可以高效地并发处理大规模网络扫描。

#### Acceptance Criteria

1. WHEN 用户提供 CIDR 格式的网段输入, NetWeed SHALL 解析并将网段拆分为多个 /24 子网任务。
2. WHEN 网段输入格式无效, NetWeed SHALL 返回明确的错误提示并退出。
3. WHILE 处理网段拆分, NetWeed SHALL 支持最小 /16 到最大 /24 的网段范围。
4. NetWeed SHALL 为每个 /24 子网任务分配唯一的任务标识符。

### Requirement 2: 黑洞抽样预检

**User Story:** AS 安全运维人员, I want 快速识别明显的代答网段, so that 节省扫描资源并提高效率。

#### Acceptance Criteria

1. WHEN 开始扫描某个 /24 子网, NetWeed SHALL 先对该子网进行黑洞抽样预检。
2. NetWeed SHALL 从 /24 子网中随机选择 5 个通常不分配的 IP 地址进行探测。
3. IF 黑洞抽样的 5 个 IP 全部响应, NetWeed SHALL 将该子网标记为"高危代答网段"。
4. WHEN 子网被标记为"高危代答网段", NetWeed SHALL 跳过后续的详细扫描步骤。
5. NetWeed SHALL 支持配置黑洞抽样 IP 地址的数量。

### Requirement 3: ICMP 探测与 TTL 特征提取

**User Story:** AS 安全运维人员, I want 获取每个存活 IP 的 TTL 值, so that 可以通过 TTL 聚合分析识别代答设备。

#### Acceptance Criteria

1. WHEN 对 IP 进行 ICMP 探测, NetWeed SHALL 构造原始 ICMP Echo Request 数据包。
2. WHEN 收到 ICMP Echo Reply, NetWeed SHALL 从 IP 头部提取 TTL 字段值。
3. WHEN 收到 ICMP Echo Reply, NetWeed SHALL 从 IP 头部提取 IPID 字段值。
4. IF ICMP 探测超时, NetWeed SHALL 记录该 IP 为不可达状态。
5. NetWeed SHALL 支持配置 ICMP 探测的超时时间和重试次数。

### Requirement 4: TCP 探测支持

**User Story:** AS 安全运维人员, I want 同时使用 TCP SYN 探测, so that 可以检测仅对 TCP 代答的设备。

#### Acceptance Criteria

1. NetWeed SHALL 支持配置 TCP 探测的目标端口列表。
2. WHEN 进行 TCP SYN 探测, NetWeed SHALL 构造原始 TCP SYN 数据包。
3. WHEN 收到 TCP SYN/ACK 响应, NetWeed SHALL 提取 IP 头部的 TTL 和 IPID 字段。
4. WHEN 收到 TCP RST 响应, NetWeed SHALL 将该端口标记为关闭状态。
5. NetWeed SHALL 支持配置 TCP 探测的超时时间。

### Requirement 5: 应用层指纹提取

**User Story:** AS 安全运维人员, I want 提取 Web 服务和证书指纹, so that 可以通过指纹一致性识别代答设备。

#### Acceptance Criteria

1. WHEN 探测 HTTP 端口（如 80）, NetWeed SHALL 获取 HTTP 响应的标题和内容哈希。
2. WHEN 探测 HTTPS 端口（如 443）, NetWeed SHALL 获取 SSL 证书并计算指纹哈希。
3. WHEN 探测 SSH 端口（如 22）, NetWeed SHALL 获取 SSH Banner 信息。
4. NetWeed SHALL 对获取的应用层响应计算 SHA256 哈希值用于比对。
5. IF 应用层探测超时或失败, NetWeed SHALL 记录该 IP 的应用层指纹为空。

### Requirement 6: TTL 聚合分析

**User Story:** AS 安全运维人员, I want 自动分析 TTL 值的分布, so that 可以识别 TTL 值异常一致的网段。

#### Acceptance Criteria

1. WHEN 完成 /24 子网的扫描, NetWeed SHALL 统计所有存活 IP 的 TTL 值分布。
2. IF 某个 /24 子网的存活 IP 数量大于 250 且 TTL 值完全一致, NetWeed SHALL 将该子网标记为"代答网段"。
3. NetWeed SHALL 计算 TTL 值的方差和标准差作为辅助判断指标。
4. NetWeed SHALL 支持 TTL 聚合分析的阈值配置（如最小存活 IP 数量）。

### Requirement 7: IPID 序列分析

**User Story:** AS 安全运维人员, I want 分析 IPID 的连续性, so that 可以识别来自同一操作系统的代答行为。

#### Acceptance Criteria

1. WHEN 收集到同一子网多个 IP 的 IPID 值, NetWeed SHALL 分析 IPID 的连续性。
2. IF IPID 值呈现连续递增特征, NetWeed SHALL 增加该子网的代答嫌疑评分。
3. NetWeed SHALL 支持 IPID 序列分析的数量阈值配置。
4. NetWeed SHALL 生成 IPID 序列的统计报告。

### Requirement 8: 应用层指纹比对

**User Story:** AS 安全运维人员, I want 比对不同 IP 的应用层指纹, so that 可以识别指纹异常一致的网段。

#### Acceptance Criteria

1. WHEN 完成 /24 子网的应用层探测, NetWeed SHALL 统计所有响应的指纹哈希分布。
2. IF 某个 /24 子网的应用层指纹哈希完全一致, NetWeed SHALL 将该子网标记为"代答网段"。
3. NetWeed SHALL 生成应用层指纹的统计报告，包括唯一指纹数量和分布。
4. NetWeed SHALL 支持配置应用层指纹比对的样本数量。

### Requirement 9: 多维度综合研判

**User Story:** AS 安全运维人员, I want 综合多个维度的分析结果, so that 可以更准确地判断代答网段。

#### Acceptance Criteria

1. NetWeed SHALL 综合存活率、TTL 聚合、IPID 序列、应用层指纹四个维度的分析结果。
2. IF 某个 /24 子网的存活率超过阈值且（TTL 一致或应用层指纹一致）, NetWeed SHALL 将该子网判定为"代答网段"。
3. NetWeed SHALL 为每个 /24 子网生成代答概率评分。
4. NetWeed SHALL 支持配置各维度的权重和阈值。

### Requirement 10: 结果报告生成

**User Story:** AS 安全运维人员, I want 生成清晰的扫描报告, so that 可以快速了解代答网段和真实资产。

#### Acceptance Criteria

1. WHEN 扫描完成, NetWeed SHALL 生成两份独立的报告文件。
2. NetWeed SHALL 生成 valid_assets.csv 文件，包含过滤后的真实存活 IP 列表。
3. NetWeed SHALL 生成 proxy_networks.csv 文件，包含被判定为代答的网段及判定原因。
4. 每份报告 SHALL 包含扫描时间、扫描参数、统计摘要等信息。
5. NetWeed SHALL 支持 JSON 格式的报告输出。

### Requirement 11: 并发控制与性能优化

**User Story:** AS 安全运维人员, I want 高效并发执行扫描任务, so that 可以在合理时间内完成大规模网络扫描。

#### Acceptance Criteria

1. NetWeed SHALL 使用 Worker Pool 模式控制并发数量。
2. NetWeed SHALL 支持配置并发 Worker 的数量。
3. NetWeed SHALL 实现基于 Channel 的 Pipeline 数据流架构。
4. WHILE 执行扫描任务, NetWeed SHALL 实时显示进度信息。
5. NetWeed SHALL 支持 Ctrl+C 中断扫描并输出已完成的结果。

### Requirement 12: 命令行接口

**User Story:** AS 安全运维人员, I want 使用友好的命令行界面, so that 可以灵活配置扫描参数。

#### Acceptance Criteria

1. NetWeed SHALL 支持通过命令行参数指定目标网段。
2. NetWeed SHALL 支持配置 ICMP/TCP 探测参数（超时、重试次数）。
3. NetWeed SHALL 支持配置并发参数（Worker 数量）。
4. NetWeed SHALL 支持配置输出格式和路径。
5. NetWeed SHALL 提供帮助信息和版本信息命令。

### Requirement 13: 错误处理与日志记录

**User Story:** AS 安全运维人员, I want 获取详细的错误信息和日志, so that 可以排查扫描过程中的问题。

#### Acceptance Criteria

1. WHEN 发生错误, NetWeed SHALL 记录详细的错误信息到日志文件。
2. NetWeed SHALL 支持配置日志级别（DEBUG、INFO、WARN、ERROR）。
3. WHEN 权限不足（需要 root/管理员权限）, NetWeed SHALL 提示用户并退出。
4. WHEN 网络接口不可用, NetWeed SHALL 提示用户并退出。
5. NetWeed SHALL 支持将日志输出到文件或标准输出。

### Requirement 14: MAC 地址聚合分析（可选）

**User Story:** AS 安全运维人员, I want 在二层网络环境下分析 MAC 地址, so that 可以更准确地识别代答设备。

#### Acceptance Criteria

1. WHEN 扫描节点与目标网段在同一二层网络, NetWeed SHALL 提取 ARP 缓存表。
2. IF 多个 IP 映射到同一个 MAC 地址, NetWeed SHALL 记录该特征。
3. NetWeed SHALL 将 MAC 地址聚合信息作为辅助判断指标。
4. WHEN 无法获取 ARP 信息, NetWeed SHALL 跳过此分析维度并记录警告。
