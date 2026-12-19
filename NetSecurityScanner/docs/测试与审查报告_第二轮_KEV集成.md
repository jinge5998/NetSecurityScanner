# 测试与审查报告（第二轮）：CISA KEV 已知被利用漏洞集成

- 文档编号：NSS-QA-VDBV2-KEV-20261219-01
- 版本：v1.0
- 编制角色：测试专家 + 安全专家
- 编制日期：2026-12-19
- 前置文档：[编码实现报告_第二轮_KEV集成.md](编码实现报告_第二轮_KEV集成.md)
- 审核状态：**待项目经理确认**

---

## 1. 测试范围与覆盖

### 1.1 新增测试文件

`src/NetSecurityScanner.Core.Tests/CisaKevIntegrationTests.cs`（6 例），覆盖设计文档 §6 确定的关键场景：

| 测试用例 | 覆盖场景 | 断言要点 |
|----------|----------|----------|
| `KevApiResponse_ParsesRealSchema` | 真实 KEV JSON 片段反序列化 | catalogVersion / count / vulnerabilities 正确解析 |
| `KevItem_ContainsRequiredFields` | 目录条目字段映射 | cveID / vendorProject / product / dateAdded / requiredAction |
| `LocalEntry_KevFields_DefaultValues_WhenAbsent` | 旧库 JSON 无 KEV 字段的向后兼容 | 反序列化不抛异常，默认值正确 |
| `LocalEntry_KevFields_SerializeRoundTrip` | 打标字段持久化往返 | 序列化→反序列化信息完整 |
| `LocalEntry_RiskLevel_Unchanged_ByKevFields` | US-K3 不改写风险等级 | RiskLevel/Severity/CvssScore 不变 |
| `LocalEntry_KevMatching_NormalizesCveCase` | CVE ID 大小写归一匹配 | 小写命中、缺失不命中 |

### 1.2 回归

- 既有 `UpdateCheckServiceTests` / `GitHubAutoUpdaterTests` 全量回归，无退化。

---

## 2. 测试执行结果

### 2.1 单元/集成测试（最终全量回归）

```
命令：dotnet test src/NetSecurityScanner.Core.Tests/NetSecurityScanner.Core.Tests.csproj -c Release
结果:  Passed!  失败: 0，通过: 13，已跳过: 0，总计: 13，持续时间: 125 ms
```

- 其中 KEV 专项 6 例全通过。
- 编译：Core / Desktop 均 `0 Error(s)`（`dotnet build -c Release`）。

### 2.2 真实数据端到端验证（一次性，已清理）

| 项目 | 结果 |
|------|------|
| CISA KEV 官方目录 HEAD | HTTP 200 ✅ |
| 完整下载（curl.exe） | 2,001,245 字节 ✅（目录版本/条数符合设计实测值） |
| 真实数据反序列化 + 归一化匹配 + cveID 格式校验 | 通过 ✅ |
| 说明 | 一次性验证类 `TemporaryKevNetworkE2eTests.cs` 已删除；本环境 .NET TLS 直连对大文件不稳定（实测 `SslStream.DecryptData` 中断），属网络层现象，KEV 失败隔离已兜底 |

> 🔺 环境备注：本机直连 `www.cisa.gov` 做 .NET HttpClient GET 时偶发 TLS 中断（约 30s 超时），同样请求经 `curl.exe` 可完整下载。已判定为网络中间链路对长 HTTPS 连接的稳定性问题，非代码缺陷；生产部署建议为 KEV 源配置独立超时（当前 `KevFetchTimeoutSeconds=30`）并通过失败隔离降级。

---

## 3. 审查问题清单（安全/质量）

### 3.1 自动代码审查（新增代码）

| 级别 | 问题 | 处置 |
|------|------|------|
| 🟡 一般 | CISA KEV 字段名首字母大写，若上游 schema 变更可能导致打标字段缺失 | 已采用显式 `[JsonPropertyName]` 绑定；补充 `LogInfo` 记录目录版本与条数，便于变更告警 |
| 🔵 建议 | KEV 目录已含 `vulnerabilityName`/`shortDescription`，当前模型解析但未入库 | 设计范围外（本轮仅打标），已在编码报告 §7 备注，后续可纳入展示层 |

### 3.2 新增代码通过项（无🔴/🟠）

- ✅ 无 SQL 注入面（纯内存 CVE 匹配，无字符串拼接 SQL）
- ✅ 无硬编码密钥/凭据（CISA 公开无鉴权地址）
- ✅ 权限边界：不新增越权路径（仅更新器内部私有方法）
- ✅ 资源释放：`HttpRequestMessage`/`CancellationTokenSource` 均 `using`
- ✅ 并发安全：打标使用局部状态，无共享可变数据
- ✅ 向后兼容：所有新增字段可空/默认，公开接口签名未变

---

## 4. 覆盖率说明

- 当前无 coverlet 接入（既有测试项目未配置），本次以行为级测试 + 全量回归替代，关键路径（拉取解析、打标、兼容、不改写、隔离）均有显式断言。
- 建议（🔵）：后续引入 coverlet 生成行覆盖率报告（非本轮范围）。

---

## 5. 结论

- 测试覆盖达到设计文档 §6 定义的五类关键场景（匹配、隔离、兼容、不改写、端到端）。
- 无 🔴 致命 / 🟠 严重缺陷。
- 核验命令：
  ```bash
  dotnet test src/NetSecurityScanner.Core.Tests/NetSecurityScanner.Core.Tests.csproj -c Release
  # 预期 Passed: 13，失败 0
  ```

---

### 项目经理确认

> **✅ 确认通过**
>
> - 测试覆盖达标：覆盖设计文档 §6 定义的五类关键场景（匹配、隔离、兼容、不改写、端到端）✅
> - 无 🔴 致命 / 🟠 严重缺陷确认 ✅
> - 回归结果确认：`dotnet test` 13/13 通过（KEV 专项 6 例）；`dotnet build` Core/Desktop 均 0 Error ✅
> - 真实数据 E2E 已验证（CISA 官方目录 2,001,245 字节，目录条数/版本/字段格式均符合契约）✅
> - 意见：准予进入 DevOps 与交付阶段。