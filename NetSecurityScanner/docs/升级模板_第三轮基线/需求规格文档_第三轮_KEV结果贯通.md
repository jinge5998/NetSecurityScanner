# 需求规格文档（第三轮）：CISA KEV 已知被利用信号贯通扫描结果与展示链路

- **文档编号**：SRS-R3-KEV-VISIBILITY
- **版本**：v1.0
- **日期**：2026-12-19
- **前置依赖**：第二轮 KEV 集成交付（G9，✅ 已闭环）；本需求完全构建于第二轮已完成的 KEV 落库能力之上
- **关联文档**：[系统设计文档_第二轮_KEV集成.md](./系统设计文档_第二轮_KEV集成.md)｜[编码实现报告_第二轮_KEV集成.md](./编码实现报告_第二轮_KEV集成.md)

---

## 1. 背景与问题陈述（代码实证）

第二轮已完成 CISA KEV 目录拉取、打标与本地库落库，代码实证确认 KEV 数据流**在落库后即中断**：

| 链路节点 | 载体类型 | 是否含 KEV 字段 | 证据 |
|---|---|---|---|
| 本地库落库 | `LocalVulnerabilityEntry` | ✅ 含（`IsKnownExploited`/`KevAddedDate`/`KevRequiredAction`/`KevVendor`/`KevProduct`） | [LocalVulnerabilityEntry.cs](file:///d:/360安全浏览器下载/软件开发备份/网络安全漏洞扫描/NetSecurityScanner/src/NetSecurityScanner.Core/Models/LocalVulnerabilityEntry.cs#L170-L199) |
| 扫描引擎读取 | `LocalVulnerabilityLibrary` 查询（`GetForPort`/`GetForService`） | ✅ 可读 | [VulnerabilityScanner.cs](file:///d:/360安全浏览器下载/软件开发备份/网络安全漏洞扫描/NetSecurityScanner/src/NetSecurityScanner.Core/Services/VulnerabilityScanner.cs#L770-L802) |
| **扫描结果模型** | `VulnerabilityResult` | 🔺 **无** | [VulnerabilityResult.cs](file:///d:/360安全浏览器下载/软件开发备份/网络安全漏洞扫描/NetSecurityScanner/src/NetSecurityScanner.Core/Models/VulnerabilityResult.cs#L3-L24) |
| **HTML/CSV/Word 报告** | `ScanReportExporter` 等渲染通道 | 🔺 **无 KEV 列** | [ScanReportExporter.cs](file:///d:/360安全浏览器下载/软件开发备份/网络安全漏洞扫描/NetSecurityScanner/src/NetSecurityScanner.Core/Services/ScanReportExporter.cs#L44-L92) |
| **漏洞详情窗口** | `VulnerabilityDetailWindow(VulnerabilityResult)` | 🔺 **无 KEV 区** | [VulnerabilityDetailWindow.xaml.cs](file:///d:/360安全浏览器下载/软件开发备份/网络安全漏洞扫描/NetSecurityScanner/src/NetSecurityScanner.Desktop/Views/Views/VulnerabilityDetailWindow.xaml.cs#L20) |

**结论**：KEV 标记仅为库内数据，扫描结果、报告、明细三个面向用户的关键出口均不感知"该漏洞正被野外利用"。对于安服/运营人员，这是全库中优先级最高的一类漏洞——"已进 CISA KEV 目录"意味着被利用是**已发生事实**而非理论风险，当前不可见的现状构成安全信号断链。

## 2. 目标

在不破坏既有接口与流程的前提下，将 KEV 打标信号**贯通**到扫描结果模型、结构化报告（HTML/CSV）、漏洞详情窗口三处用户触点，并对 KEV 命中项在扫描结果列表提供**显著标识与排序加权**。

## 3. 非目标（Scope Out）

- ❌ 不改变扫描引擎匹配算法（端口/服务匹配语义不动）
- ❌ 不改写风险等级：KEV 命中**不**提升 `RiskLevel`
- ❌ 不引入 EPSS 数据源（保持第二轮决策：数据源未验证暂不纳入）
- ❌ 不新增数据库表结构、不迁移历史扫描记录（仅对**新增扫描结果**生效；历史数据维持原样）
- ❌ 不涉及 UI 大规模重构：仅在既有窗口内新增标识/字段区

## 4. 用户故事

| 编号 | 用户 | 故事 | 优先级 |
|---|---|---|---|
| US-R3-01 | 安全运营人员 | 作为安服人员，我查看扫描结果漏洞列表时，需要一眼识别哪些漏洞"已被野外利用（KEV）"，以便将其列为最高处理对象 | P0 |
| US-R3-02 | 安全运营人员 | 作为安服人员，我打开漏洞详情时，需要看到 CISA 建议的处置动作（Required Action）与进入 KEV 目录的日期，以指导我的处置节奏 | P0 |
| US-R3-03 | 管理层/报告接收方 | 作为报告接收方，我阅读导出的 HTML/CSV 报告时，需要看到每一条漏洞是否被 KEV 标记，避免关键情报被格式截断 | P1 |
| US-R3-04 | 安全运营人员 | 作为安服人员，我希望 KEV 命中的漏洞在结果列表排序时优先靠前，以便聚焦最紧迫项 | P2 |

## 5. 验收标准矩阵（Given-When-Then）

| 编号 | Given | When | Then | 验证方式 |
|---|---|---|---|---|
| AC-R3-01 | 本地库存在 `IsKnownExploited=true` 且端口/服务命中的条目；执行端口扫描 | 扫描引擎生成 `VulnerabilityResult` | 结果对象携带 `IsKnownExploited=true`、`KevRequiredAction`、`KevAddedDate`、`KevVendor`、`KevProduct` | 单元测试断言字段映射 |
| AC-R3-02 | 本地库 `IsKnownExploited=false` 或无 KEV 数据的条目命中 | 扫描引擎生成 `VulnerabilityResult` | KEV 字段为默认值（`false`/`string.Empty`/`null`），无异常 | 单元测试 + 兼容断言 |
| AC-R3-03 | 一个扫描产生 3 条结果，其中 1 条 KEV 命中 | 渲染 HTML 报告 | HTML 漏洞表含"KEV 已利用"列，该行显示标记（如 ✅/🔴），非命中行为空或"-" | 单元测试断言 HTML 包含列头与标记文本 |
| AC-R3-04 | 同一扫描结果 | 渲染 CSV 报告 | CSV 漏洞表在既有 7 列后追加 KEV 列，RFC 4180 转义仍生效 | 单元测试断言列数与转义 |
| AC-R3-05 | 用户在结果列表选中 KEV 命中漏洞 | 打开漏洞详情窗口 | 详情界面显示"已知被利用"标识及 CISA 处置动作/进目录日期/厂商/产品 | WPF 手工冒烟 + 代码review（构造方法传入含 KEV 的结果） |
| AC-R3-06 | 结果列表含 KEV 与非 KEV 项 | 按"风险优先"排序展示 | KEV 命中项在同等风险等级下优先于非 KEV 项 | 单元测试断言排序稳定性 |
| AC-R3-07 | 旧扫描结果数据（第三轮升级前序列化）反序列化 | 加载展示 | 无异常，KEV 字段默认值，不崩溃 | 单元测试 + 兼容断言 |
| AC-R3-08 | 全量回归 | 执行 `dotnet build` + `dotnet test` | 原测试全绿 + 新增 KEV 贯通测试全绿；Core/Desktop 0 Error | CI 命令 |

## 6. 非功能需求（NFR）

| 维度 | 指标 |
|---|---|
| 兼容性 | 公开构造与签名零改动；`VulnerabilityResult` 新增字段全部可空/默认；旧报告渲染通道行为不变 |
| 性能 | 新增字段为纯内存赋值，无任何新 I/O、无网络请求，扫描耗时影响 ≤0% 可测增量 |
| 正确性 | KEV 标记仅跟随扫描时的本地库快照，不追溯修改历史数据 |
| 可维护性 | 新增逻辑集中在扫描引擎填充方法 + 两个导出方法 + 一个 WPF 窗口，改动面 ≤ 5 文件 |
| 安全 | 报告渲染沿用既有 HTML/CSV 转义；KEV 的 `RequiredAction`/vendor/product 属 CISA 公开数据，无敏感信息泄露风险 |
| 数据一致性 | 不记录"KEV 匹配时快照"于扫描历史，避免历史数据重算与歧义（明确在文档声明该取舍） |

## 7. 风险标注

| 编号 | 风险 | 等级 | 缓解 |
|---|---|---|---|
| 🔺 R1 | `VulnerabilityResult` 被多个窗口/服务引用（ExpertMode/BatchScan/ScanHistory/Comparison 等），字段扩展若破坏序列化可能影响缓存 | 中 | 新增字段全部默认值/可空；历史序列化兼容测试兜底（AC-R3-07） |
| 🔺 R2 | 本地库 KEV 打标依赖第二轮更新流；**旧库从未打过 KEV 标记**，若用户不触发更新则扫描无 KEV 信号 | 高 | 报告/文档明确指引：正式使用前至少执行一次完整更新以注入 KEV 打标；在详情窗口无 KEV 时展示"未同步 KEV"提示；**上线检查清单（阶段5）强制加入"首次执行完整更新"步骤** |
| 🔺 R3 | 排序加权若实现不当可能改变既有排序契约 | 低 | 排序仅在"风险等级相同"时后置加权（稳定排序），单元测试断言旧排序不受影响 |
| 🔺 R4 | WPF 窗口改动涉及 XAML 绑定，存在运行时绑定失败风险 | 中 | 新增字段使用简单标签呈现，绑定路径以手工冒烟 + 静态检查双保障 |

## 8. 影响面预估

| 影响项 | 说明 |
|---|---|
| 修改文件 | `VulnerabilityResult.cs`（+KEV 字段）、`VulnerabilityScanner.cs`（填充）、`ScanReportExporter.cs`（HTML/CSV 加列）、`VulnerabilityDetailWindow.xaml(.cs)`（详情展示） |
| 新增测试 | `KevVisibilityTests.cs`（映射/兼容/报告/排序，Core 可单测） |
| 新增文档 | 《系统设计文档_第三轮》、后续编码实现报告/测试报告/运维手册增量 |
| 明确不改 | 主更新流程、匹配算法、风险等级、`LocalVulnerabilityEntry` 结构、公开接口签名 |

---

> 文档撰写人：安全架构师（第三轮需求分析）
>
> ⏳ 待项目经理审核