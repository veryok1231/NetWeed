# 需求实施计划

- [ ] 1. 初始化项目结构和依赖
   - 创建 Go 模块和基础目录结构 (cmd/, internal/, pkg/)
   - 初始化 go.mod 并添加依赖 (cobra, viper, zap, gopacket)
   - 创建 main.go 入口文件

- [ ] 2. 实现核心数据模型和错误处理
  - [ ] 2.1 定义核心数据结构 (Task, TaskStatus, Verdict, IPResult)
    - 创建 internal/models/task.go，定义 TaskStatus, Verdict, IPResult, Task 结构体
    - 参考设计文档 Data Models 章节

  - [ ] 2.2 定义错误类型和错误处理函数
    - 创建 internal/errors/errors.go，定义 ErrorCode, NetWeedError 及相关错误处理函数
    - 参考设计文档 Error Handling 章节

- [ ] 3. 实现日志模块
  - [ ] 3.1 实现结构化日志初始化
    - 创建 pkg/logger/logger.go，实现 InitLogger 和 WithContext 函数
    - 参考需求 13: 错误处理与日志记录

- [ ] 4. 实现配置模块
  - [ ] 4.1 定义配置结构和默认值
    - 创建 internal/config/config.go，定义 Config 结构体和默认配置
    - 参考设计文档配置数据结构章节

  - [ ] 4.2 实现命令行参数解析和配置加载
    - 实现 LoadConfig 函数，使用 cobra 和 viper 解析命令行参数
    - 参考需求 12: 命令行接口

- [ ] 5. 实现数据包引擎 (核心模块)
  - [ ] 5.1 实现数据包引擎基础结构
    - 创建 internal/packet/engine.go，定义 Engine 和 PacketResult 结构体
    - 实现网络接口自动选择和初始化
    - 参考需求 3: ICMP 探测与 TTL 特征提取

  - [ ] 5.2 实现 ICMP 数据包构造和发送
    - 实现 SendICMP 函数，构造原始 ICMP Echo Request 数据包
    - 解析 ICMP Echo Reply，提取 TTL 和 IPID 字段
    - 参考需求 3, 验收标准 1-3

  - [ ] 5.3 实现 TCP SYN 数据包构造和发送
    - 实现 SendTCP 函数，构造原始 TCP SYN 数据包
    - 解析 TCP SYN/ACK 和 RST 响应
    - 参考需求 4: TCP 探测支持

  - [ ] 5.4 实现批量发送功能
    - 实现 SendBatch 函数，支持批量发送 ICMP 探测
    - 参考需求 11: 并发控制与性能优化

- [ ] 6. 实现预检抽样器
  - [ ] 6.1 实现黑洞 IP 生成
    - 创建 internal/sampler/sampler.go，实现 generateBlackholeIPs 函数
    - 参考需求 2: 黑洞抽样预检，验收标准 2

  - [ ] 6.2 实现预检抽样逻辑
    - 实现 Sample 函数，执行黑洞抽样并返回结果
    - 参考需求 2: 黑洞抽样预检，验收标准 1, 3, 4

- [ ] 7. 实现应用层探针
  - [ ] 7.1 实现 HTTP 探测
    - 创建 internal/probe/probe.go，实现 ProbeHTTP 函数
    - 获取 HTTP 响应标题和计算内容哈希
    - 参考需求 5: 应用层指纹提取，验收标准 1

  - [ ] 7.2 实现 HTTPS 探测和证书指纹
    - 实现 ProbeHTTPS 函数，获取 SSL 证书并计算指纹哈希
    - 参考需求 5: 应用层指纹提取，验收标准 2

  - [ ] 7.3 实现 SSH Banner 探测
    - 实现 ProbeSSH 函数，获取 SSH Banner 信息
    - 参考需求 5: 应用层指纹提取，验收标准 3

- [ ] 8. 实现特征分析器
  - [ ] 8.1 实现 TTL 聚合分析
    - 创建 internal/analyzer/analyzer.go，实现 analyzeTTL 函数
    - 计算 TTL 唯一值数量、方差和标准差
    - 参考需求 6: TTL 聚合分析

  - [ ] 8.2 实现 IPID 序列分析
    - 实现 analyzeIPID 函数，检测 IPID 连续递增特征
    - 参考需求 7: IPID 序列分析

  - [ ] 8.3 实现应用层指纹比对
    - 实现 analyzeFingerprint 函数，统计指纹哈希分布
    - 参考需求 8: 应用层指纹比对

  - [ ] 8.4 实现综合研判逻辑
    - 实现 calculateVerdict 和 Analyze 函数
    - 综合多维度分析结果判定代答网段
    - 参考需求 9: 多维度综合研判

- [ ] 9. 实现报告生成器
  - [ ] 9.1 定义报告数据结构
    - 创建 internal/reporter/reporter.go，定义 ValidAsset 和 ProxyNetwork 结构体
    - 参考设计文档报告生成器章节

  - [ ] 9.2 实现 CSV 报告生成
    - 实现 writeCSV 函数，生成 valid_assets.csv 和 proxy_networks.csv
    - 参考需求 10: 结果报告生成，验收标准 1-3

  - [ ] 9.3 实现 JSON 报告生成
    - 实现 writeJSON 函数，支持 JSON 格式输出
    - 参考需求 10: 结果报告生成，验收标准 5

- [ ] 10. 实现任务调度器和 Pipeline
  - [ ] 10.1 实现任务生成器
    - 创建 internal/dispatcher/dispatcher.go
    - 实现 generateTasks 函数，将 CIDR 拆分为 /24 子网任务
    - 参考需求 1: 网段解析与任务调度

  - [ ] 10.2 实现 Worker Pool
    - 实现 WorkerPool 结构体和 Start/Stop 方法
    - 参考需求 11: 并发控制与性能优化，验收标准 1-2

  - [ ] 10.3 实现 Pipeline 数据流
    - 实现 Dispatcher 的 Start 方法，串联各处理阶段
    - 实现基于 Channel 的任务传递
    - 参考需求 11: 并发控制与性能优化，验收标准 3

- [ ] 11. 实现命令行入口
  - [ ] 11.1 实现根命令
    - 创建 cmd/root.go，定义根命令和全局参数
    - 实现版本信息命令
    - 参考需求 12: 命令行接口，验收标准 1, 5

  - [ ] 11.2 实现扫描命令
    - 创建 cmd/scan.go，实现 scan 子命令
    - 整合所有模块，执行完整扫描流程
    - 参考需求 12: 命令行接口，验收标准 2-4

  - [ ] 11.3 实现优雅关闭
    - 实现信号处理，支持 Ctrl+C 中断
    - 参考需求 11: 并发控制与性能优化，验收标准 5

- [ ] 12. 实现进度显示
  - [ ] 12.1 实现实时进度输出
    - 在扫描过程中显示当前进度和统计信息
    - 参考需求 11: 并发控制与性能优化，验收标准 4

- [ ] 13. 检查点 - 验证核心功能
  - 编译并测试基本功能是否正常
  - 确保所有模块正确集成

- [ ] 14. 添加权限检查
  - [ ] 14.1 实现启动时权限检查
    - 检测是否有足够的权限运行原始套接字
    - 参考需求 13: 错误处理与日志记录，验收标准 3

- [ ] 15. 完善 README 和使用文档
  - [ ] 15.1 创建 README.md
    - 包含安装说明、使用示例、权限要求
    - 参考设计文档 Implementation Notes 章节

- [ ] 16. 最终检查点
  - 完整测试扫描流程
  - 验证所有需求是否满足
