# 部署与运维手册（第二轮）：CISA KEV 已知被利用漏洞集成

- 文档编号：NSS-OPS-VDBV2-KEV-20261219-01
- 版本：v1.0
- 编制角色：DevOps 专家
- 编制日期：2026-12-19
- 前置文档：[测试与审查报告_第二轮_KEV集成.md](测试与审查报告_第二轮_KEV集成.md)、[编码实现报告_第二轮_KEV集成.md](编码实现报告_第二轮_KEV集成.md)
- 基础手册：[部署与运维手册_漏洞库更新器重写.md](部署与运维手册_漏洞库更新器重写.md)（✅ 已签收）
- 审核状态：**待项目经理签收**

> 本手册是对第一轮《部署与运维手册_漏洞库更新器重写.md》的**增量更新**，仅描述第二轮 KEV 集成带来的新增构建/运维/监控/回滚事项；第一轮内容依然有效。

---

## 1. 本轮新增项总览

| 变更 | 影响面 | 说明 |
|------|--------|------|
| 新增数据源 CISA KEV | 更新流程 | 更新器在合并前拉取 KEV 官方目录；本地库同步阶段执行 CVE 精确打标 |
| 本地库新增 5 个 KEV 字段 | 数据文件 | 主库 JSON 条目新增 `isKnownExploited`/`kevAddedDate`/`kevRequiredAction`/`kevVendor`/`kevProduct` |
| 更新审计扩展 | 日志/历史 | `KevCount`/`KevMatchedCount`/`KevFailed` 及失败源 `CISA-KEV` |

---

## 2. 构建与发布流程（增量）

| 步骤 | 命令 | 期望 |
|------|------|------|
| 1 构建 | `dotnet build src/NetSecurityScanner.Core/NetSecurityScanner.Core.csproj -c Release` | 0 Error |
| 2 构建 | `dotnet build src/NetSecurityScanner.Desktop/NetSecurityScanner.Desktop.csproj -c Release` | 0 Error |
| 3 测试 | `dotnet test src/NetSecurityScanner.Core.Tests/NetSecurityScanner.Core.Tests.csproj -c Release` | 13/13 通过 |
| 4 发布 | 沿用第一轮既有发布配置（自包含/框架依赖） | exe 可运行 |

## 3. 环境配置说明（新增）

| 配置项 | 位置 | 说明 |
|--------|------|------|
| KEV 拉取超时 | `KevFetchTimeoutSeconds = 30`（代码常量） | 单次 KEV 拉取硬超时，超时即失败隔离 |
| KEV 数据源地址 | `CisaKevCatalogUrl`（代码常量） | CISA 官方无鉴权 JSON 目录，**无需 API Key** |
| 数据目录 | `%LOCALAPPDATA%\NetSecurityScanner\`（沿用） | 无新增目录 |

**密钥占位符原则**：KEV 为公开无鉴权数据源，本轮无新增密钥；继续遵循"凭据仅放环境变量"原则。

## 4. 数据文件影响（新增字段样例）

`vulnerability_database.json` 条目（KEV 命中后）：

```json
{
  "cveId": "CVE-2026-152070",
  "riskLevel": "高",
  "cvssScore": 9.8,
  "isKnownExploited": true,
  "kevAddedDate": "2026-12-18T00:00:00",
  "kevRequiredAction": "Apply mitigations in accordance with vendor instructions.",
  "kevVendor": "Acronis",
  "kevProduct": "Acronis Backup"
}
```

- 未命中 KEV 的条目：五字段为默认值（`false`/`null`/空串），不产生结构差异。
- 旧版本程序读取新库：多出的字段被忽略，兼容（反序列化按成员匹配，未知成员忽略）。
- 新版程序读取旧库：五字段为默认值（已测 `LocalEntry_KevFields_DefaultValues_WhenAbsent`）。

## 5. 监控与告警指标（新增）

| 指标 | 数据来源 | 说明 / 异常阈值 |
|------|---------|-----------------|
| KEV 拉取是否成功 | 更新日志 `CISA KEV 数据源成功：N 条` | 无该行 → 拉取失败（失败源含 `CISA-KEV`） |
| KEV 命中打标数 | 日志 `KEV 命中打标：本地库中共 N 条` | N=0 但 KevCount>0 时建议核查 CVE 编号归一一致性 |
| KEV 目录版本 | 日志 `（版本 {catalogVersion}）` | 长期不更新 → 关注 CISA 侧问题或网络被墙 |
| 失败隔离状态 | 更新审计 `失败源` | `CISA-KEV` 出现 → 非致命，主源不受影响；连续多次 → 排查网络 |

## 6. 应急操作（新增）

### 6.1 KEV 拉取失败
- **无需人工干预**：失败隔离保证主数据源（NVD/CNNVD/CNCERT）照常更新与保存。
- 观测：更新日志出现 `CISA KEV 请求失败/超时`，`stats.FailedSources` 含 `CISA-KEV`。
- 处理：检查到 `www.cisa.gov` 的 HTTPS 连通性；若被防火墙阻断，可在下次网络恢复后自然重试（KEV 拉取不参与退避策略，只影响打标）。

### 6.2 库文件打标异常（如大批量误标）
- 用 `.bak` 或快照/baseline 回滚（同第一轮 §6.1），重开后重新触发一次完整更新即可重建打标。

## 7. 上线检查清单（KEV 相关增量）

- [ ] `dotnet build` Core / Desktop 均 0 Error
- [ ] `dotnet test` 12/13 通过（含 KEV 专项 6 例；如含网络依赖类则跳过）
- [ ] 首次联网更新日志出现 `CISA KEV 数据源成功：N 条`
- [ ] 更新后某条真实 KEV 漏洞 `isKnownExploited=true`（抽样比对 CISA 目录）
- [ ] 关闭网络模拟 KEV 失败：更新仍成功、失败源出现 `CISA-KEV`（失败隔离）
- [ ] 旧版程序读取新库、新版程序读取旧库均无异常（双向兼容）

---

## 项目经理签收

> **✅ 签收交付**
>
> - 交付物完整：增量构建/配置/数据影响/监控/回滚/上线清单齐备 ✅
> - 回滚方案明确（.bak + 快照/baseline 双通道；KEV 打标可随完整更新重建）✅
> - 环境风险说明充分（本机 TLS 长连不稳定已记录，生产建议独立超时）✅
> - 意见：准予交付，与第一轮手册配合构成完整运维基线。