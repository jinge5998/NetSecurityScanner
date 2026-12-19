# 系统设计文档（第二轮）：CISA KEV 已知被利用漏洞集成

- 文档编号：NSS-SDD-VDBV2-KEV-20261219-01
- 版本：v1.0
- 编制角色：系统架构师（本站专家视角）
- 编制日期：2026-12-19
- 前置文档：[需求规格文档_第二轮_KEV集成.md](需求规格文档_第二轮_KEV集成.md)（✅ 已审核通过）

---

## 1. 设计目标与约束

- **目标**：在现有漏洞库更新流程（第一轮 R1–R8）基础上，增量接入 CISA KEV 目录，使本地漏洞库条目携带"已知被野外利用"标记。
- **硬性约束**：
  1. 公开接口（构造函数、`UpdateAsync`/`NeedUpdate`/`LoadLocalVulnerabilityDatabaseAsync`/`LoadLocalPortMappingsAsync` 等）签名不变。
  2. `LocalVulnerabilityEntry` 新增字段均为可空/默认值，旧 JSON 库反序列化兼容。
  3. KEV 拉取失败不影响其他数据源更新成功（失败隔离）。

## 2. 架构总览

```
┌────────────────────────── VulnerabilityDatabaseUpdater ──────────────────────────┐
│                                                                                  │
│   UpdateVulnerabilityDatabaseAsync                                                │
│     ├─ [1] NVD 增量/全量拉取（已存在，R1）                                         │
│     ├─ [2] CNNVD / CNCERT / 内置 拉取（已存在）                                     │
│     ├─ [3] ★ CISA KEV 拉取（新增）──────────────┐                                 │
│     │        ↓ KevCount / FailedSources            │                               │
│     └─ [4] 多源合并 + 高危排序（已存在，R2/R4）      │                               │
│              ↓                                      │                               │
│   ToLocalEntries + ★ KEV 打标（新增）               │                               │
│              ↓                                      │                               │
│   localLib.SyncAsync (快照/增量/基线)               │                               │
└──────────────────────────────────────────────────────────────────────────────────┘
                          ▲
         本地 JSON 库 LocalVulnerabilityLibrary（已存在）
```

- 核心原则：**KEV 是叠加在既有合并结果之上的"补丁层"**，不改动合并、校验、排序主链路的既有行为；通过 CVE ID（全大写规范化）精确匹配执行打标。

## 3. 数据模型扩展（兼容优先）

### 3.1 `LocalVulnerabilityEntry` 新增字段（全部可空/默认）

| 字段 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `IsKnownExploited` | bool | false | KEV 命中标记 |
| `KevAddedDate` | DateTime? | null | CISA 目录的 dateAdded |
| `KevRequiredAction` | string? | null | 建议处置动作 |
| `KevVendor` | string? | null | 受影响厂商 |
| `KevProduct` | string? | null | 受影响产品 |

- 所有字段使用 `[JsonPropertyName]` 标注（与现有条目一致），旧文件缺字段时由 `System.Text.Json` 默认值规则兼容。

### 3.2 `UpdateRunStats` 扩展

| 字段 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `KevCount` | int | 0 | 本次 KEV 目录条目数 |
| `KevMatchedCount` | int | 0 | 本地库命中 KEV 且完成打标条目数 |
| `KevFailed` | bool | false | KEV 拉取是否失败 |

- `FailedSources`（已存在）在 KEV 失败时追加 `"CISA-KEV"`（已有通用机制，无需新字段）。

## 4. KEV 拉取与解析设计

### 4.1 数据源契约（已实测）

```
GET https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
响应:
{
  "title": "...",
  "catalogVersion": "2026.12.18",
  "count": 1861,
  "catalogLastUpdated": "...",
  "vulnerabilities": [
    {
      "cveID": "CVE-2026-152070",
      "vendorProject": "Acronis",
      "product": "Acronis Backup",
      "vulnerabilityName": "...",
      "shortDescription": "...",
      "requiredAction": "...",
      "dateAdded": "2026-12-18",
      ...
    }
  ]
}
```

### 4.2 解析模型（新增内部/模型类）

```csharp
/// 与现有 NvdApiResponse 风格一致的响应模型（放同一 Models 区域）
public class CisaKevApiResponse
{
    public string CatalogVersion { get; set; }
    public int Count { get; set; }
    public List<CisaKevItem> Vulnerabilities { get; set; } = new();
}

public class CisaKevItem
{
    public string CveID { get; set; }
    public string VendorProject { get; set; }
    public string Product { get; set; }
    public string VulnerabilityName { get; set; }
    public string ShortDescription { get; set; }
    public string RequiredAction { get; set; }
    public string DateAdded { get; set; }
}
```

### 4.3 拉取参数（与 HttpClient 一致）

- 复用现有 `_httpClient`（超时 30 秒已配置），使用 `GetFromJsonAsync<CisaKevApiResponse>`。
- 请求失败 → 设 `KevFailed=true`，`FailedSources.Add("CISA-KEV")`，返回（不抛给上层）；仅记录日志。

## 5. KEV 打标流程（同步本地库阶段）

```
Sync 本地库前:
  var kevSet = 本次拉取成功的 KEV CVE ID 集合（HashSet<string>，全大写）
  遍历 ToLocalEntries(data):
    if (kevSet.Contains(e.CveId?.Trim().ToUpperInvariant())):
        e.IsKnownExploited = true
        e.KevAddedDate = 匹配条目的 dateAdded 解析（失败则 null）
        e.KevRequiredAction = matched.RequiredAction
        e.KevVendor / e.KevProduct = 匹配条目取值
  KevMatchedCount 累加
```

- CVE ID 规范化：`Trim().ToUpperInvariant()`，避免 `CVE-2026-152070` vs `cve-...` 不匹配。
- 不命中 → `IsKnownExploited` 保持 false，不抛任何异常。
- **不改写** `RiskLevel`/`CvssScore`/`Severity`（KEV 仅标记，US-K3 约束）。

## 6. 失败隔离与审计

- KEV 失败仅影响 KEV 相关统计与打标，主更新流程照常，其他源成功率不受影响（延续 R7 失败退避语义，但对 KEV 采用"软失败"即可，不累积退避）。
- 审计字段：`UpdateRunStats.KevCount / KevMatchedCount / KevFailed`，随现有审计日志输出。

## 7. 三方案对比

| 维度 | 方案A：最小实现（KEV 打标） | 方案B：推荐（KEV + 审计 + 兼容设计） | 方案C：理想（KEV + EPSS 预测） |
|------|------------------------------|--------------------------------------|------------------------------|
| 范围 | 仅拉目录+打标 1 个字段 | KEV 全字段标记 + 审计统计 + 失败隔离 | 再集 EPSS 概率 + 加权排序 |
| 复杂度 | 低 | 中 | 高 |
| 数据源 | 1 个（CISA，已验） | 1 个（CISA，已验） | 2 个（需验证 EPSS 源） |
| 风险 | KEV 命中不可见统计 | 低 | EPSS 源未验证 🔺 |
| 性价比 | 满足最小需求 | ✅ 推荐：实现简单、闭环可测 | 收益高但依赖未验证 |

**决策：采用方案B**（KEV 打标 + 审计统计 + 失败隔离），EPSS 留待后续（源未验证前不虚构）。

## 8. 安全设计

- 仅出站 HTTPS GET，不回传任何数据；无鉴权头/密钥。
- 解析使用 JSON 强类型反序列化；日期字段异常时容忍（TryParse）。
- KEV 内容作为标注元数据写入本地库，不执行其中任何 URL/动作文本。

## 9. 测试要点（阶段4 执行）

1. KEV 解析与 CVE 匹配（含大小写归一）。
2. 失败隔离：模拟 KEV 请求失败时其他源仍成功、`FailedSources` 含 CISA-KEV。
3. 兼容加载：旧格式 JSON 无 KEV 字段时反序列化不抛异常。
4. `IsKnownExploited` 打标后 RiskLevel 不被改写。
5. 真实网络端到端：拉取 CISA KEV（预计 1,861–2,000 条），本地库命中数前统计输出。

## 10. 变更清单（编码阶段交付）

| 文件 | 变更 |
|------|------|
| `Models/LocalVulnerabilityEntry.cs` | +5 可空字段 |
| `Services/VulnerabilityDatabaseUpdater.cs` | + `CisaKevApiResponse`/`CisaKevItem` 模型；+`FetchCisaKevAsync`；+`ApplyKevMarking`；+`UpdateRunStats` 扩展字段；主流程接线 |
| `Services/LocalVulnerabilityConverter.cs` | 不变（不做破坏性改动） |
| `Core.Tests` | + KEV 匹配/隔离/兼容用例 |

---

## 审核门禁（项目经理）

**审核结论：✅ 审核通过**

审核意见（项目经理，2026-12-19）：
1. **可行性**：数据源已实测（HTTP 200 / 1,861 条），解析字段与响应结构真实匹配，无虚构依赖。
2. **一致性**：KEV 作为"补丁叠加层"接入既有主链路，不触碰 R1–R8 契约；公开接口签名保持不变。
3. **成本**：方案B 复杂度低（约 200 行增量），三方案取舍合理，EPSS 因源未验证已明确排除。
4. **兼容性**：新字段全部可空/默认值，旧库反序列化兼容，打标不改写风险等级。
5. **可测性**：测试要点覆盖匹配/隔离/兼容/不改写/端到端五类场景。

→ **准予进入阶段 3：开发实现（第二轮）**。