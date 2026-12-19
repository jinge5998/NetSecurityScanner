# 部署与运维手册（第三轮）：票据格式

- 文档编号：NSS-OPS-KEV-VISIBLE-20261219-01
- 版本：v1.0
- 编制角色：DevOps 专家
- 编制日期：2026-12-19
- 前置文档：[测试与审查报告_第三轮_KEV结果贯通.md](测试与审查报告_第三轮_KEV结果贯通.md)、[编码实现报告_第三轮_KEV结果贯通.md](编码实现报告_第三轮_KEV结果贯通.md)
- 基础手册：[部署与运维手册_第二轮_KEV集成.md](部署与运维手册_第二轮_KEV集成.md)（✅ 已签收）
- 审核状态：**待项目经理签收**

> 本手册是对第二轮《部署与运维手册_KEV集成.md》的**增量更新**，仅描述第三轮"KEV 已知被利用信号贯通扫描结果-展示-报告链路"带来的新增构建/数据/监控/回滚事项，以及第三轮同步完成的**上游依赖漏洞治理**（阶段4 联动）。第一、二轮内容依然有效。

---

## 1. 本轮新增项总览

| 变更 | 影响面 | 说明 |
|------|--------|------|
| `VulnerabilityResult` 扩展 5 个 KEV 字段 | 扫描结果模型 | `IsKnownExploited`/`KevRequiredAction`/`KevAddedDate`/`KevVendor`/`KevProduct`（全部可空/默认值，旧序列化兼容） |
| 扫描引擎 KEV 映射 | 专家模式扫描 | 匹配本地库条目时经 `CreateFromLocalLibraryEntry` 搬运 KEV 信号 |
| HTML/CSV/通用 CSV 报告新增 KEV 列 | 报告导出 | HTML `KEV已利用` 列；CSV `KnownExploited` 列 |
| 漏洞详情窗口 KEV 展示区 | WPF UI | 命中 KEV 时显示处置要求/入目录日期/厂商/产品；非 KEV 项布局不变 |
| 结果列表 KEV 排序加权 | WPF UI | 同级风险下 KEV 命中项稳定前置（`ThenByDescending(IsKnownExploited)`） |
| 上游依赖漏洞清零 | 构建/产物 | 4×High 传递漏洞覆盖（§4）；原生 SQLite 二进制 2.1.2→2.1.14 |

---

## 2. 构建与发布流程（增量）

| 步骤 | 命令 | 期望 |
|------|------|------|
| 1 构建 | `dotnet build src/NetSecurityScanner.Core/NetSecurityScanner.Core.csproj -c Release` | 0 Error |
| 2 构建 | `dotnet build src/NetSecurityScanner.Desktop/NetSecurityScanner.Desktop.csproj -c Release` | 0 Error |
| 3 测试 | `dotnet test src/NetSecurityScanner.Core.Tests/NetSecurityScanner.Core.Tests.csproj -c Release` | **20/20 通过**（含 KEV 贯通专项 7 例） |
| 4 依赖漏洞扫描 | `dotnet list <csproj> package --vulnerable --include-transitive` | **没有任何易受攻击的包**（Core/Tests/Desktop 三项目） |
| 5 发布 | 沿用第一、二轮既有发布配置 | exe 可运行 |

**原始发布流**：构建阶段会复制 `Data/*.json`（`CopyToOutputDirectory=PreserveNewest`）与原生 SQLite 二进制；本轮 `SQLitePCLRaw.bundle_e_sqlite3` 升级后，发布产物将包含 2.1.14 的 `e_sqlite3` 原生库——**发布后务必整机验证一次真实扫描（见 §6 上线清单 #1）**。

## 3. 环境配置说明（新增/变化）

| 配置项 | 位置 | 说明 |
|--------|------|------|
| `System.Text.Json` | Core.csproj（显式覆盖 8.0.5） | 传递漏洞 GHSA-hh2w-p6rv-4g7w 修复版本；覆盖仅影响包版本，不改 API |
| `SQLitePCLRaw.bundle_e_sqlite3` | Core.csproj（显式覆盖 2.1.14） | 传递漏洞 GHSA-2m69-gcr7-jv3q 修复版本；原生二进制随发布产物更新 |
| `System.Net.Http` / `System.Text.RegularExpressions` | Tests.csproj（显式覆盖 4.3.4 / 4.3.1） | 测试链传递漏洞修复；不影响运行时产物 |
| KEV 数据源 | 无变化 | 沿用第二轮 `CisaKevCatalogUrl`（无鉴权） |

**密钥占位符原则**：本轮无新增密钥；三、二、一轮配置项共同构成完整配置基线。

## 4. 产物与依赖变化（运维关注点）

第三轮构建产物相对第二轮的关键差异：

| 产物 | 变化 | 运维提示 |
|------|------|---------|
| `e_sqlite3.dll/.so` 原生库 | 2.1.2 → 2.1.14 | SQLite 引擎更新；发布包体积微增；首次启动需验证本地库打开/写入正常 |
| `System.Text.Json.dll` | 7.0.0 → 8.0.5 | 运行于 net6.0 平台经框架回退兼容；既有 JsonSerializer API 用法不受影响（20/20 测试锚定） |
| HTML 报告 | 漏洞表新增 `KEV已利用` 列 | 运营商可依据该列优先处置真实在野利用项；导出的 HTML 为只读自包含 |
| CSV 报告 | 漏洞行尾新增 `KnownExploited` 布尔列 | 供 SIEM/Excel 后续过滤分析 |

**兼容矩阵**（维护基线确认）：

| 场景 | 结果 |
|------|------|
| 第三轮程序读取第一/二轮旧库（无 KEV 字段） | ✅ 正常（KEV 字段默认值），详情报窗口不显示 KEV 区 |
| 第三轮程序读取未更新 KEV 目录的库 | ✅ 正常（无 KEV 信号标记 `false`），提示先执行完整更新 |
| 旧程序读取第三轮新库 | ✅ 正常（多出的 KEV 字段被忽略） |
| 第二、三轮之间的扫描结果 JSON 存档互读 | ✅ 正常（实测旧序列化反序列化无异常） |

## 5. 监控与告警指标（新增）

| 指标 | 数据来源 | 说明 / 异常阈值 |
|------|---------|-----------------|
| KEV 信号在结果中的可见性 | 专家模式结果列表/详情/报告 | 若库已含 KEV 命中但仍无信号：确认扫描前库已完整更新 |
| 报告 KEV 列 | HTML/CSV 导出文件 | 列缺失 → 大概率用了旧程序导出，重新导出 |
| 依赖漏洞扫描 | `dotnet list package --vulnerable` | **新增告警阈值：三项目任一报告 → 提级处理，回归前必须清零**（本轮基线已清零） |
| 原生 SQLite 运行错误 | 应用日志 | 升级 2.1.14 后首个真实扫描若报 SQLite 引擎异常 → 回滚路径见 §6 |

## 6. 应急操作（新增）

### 6.1 原生 SQLite 2.1.14 运行异常
- 现象：升级后首次完整更新/扫描崩溃或 SQLite 错误。
- 悲观回滚：恢复旧发布包（含 e_sqlite3 2.1.2）即可——**不回退代码**，因代码与库字段无耦合；依赖版本纯打包层。
- 深查命令：`dotnet list <csproj> package --include-transitive` 核对解析版本，确认无 NuGet 缓存污染（必要时 `dotnet nuget locals all --clear` 后重还原）。

### 6.2 KEV 信号"消失"
- 复核链路：本地库条目 `isKnownExploited=true` **必须经过一次完整更新**才能反映到本次扫描结果（KEV 信号仅跟随扫描时的本地库快照）。
- 处理：触发一次完整库更新 → 重新扫描。若仍无：检查报告/详情是否用了旧版产物；检查 `vulnerability_database.json` 中目标 CVE 是否命中打标。

### 6.3 依赖漏洞重新出现
- 触发：NuGet 源更新或 EF Core 未来主升引入新传递。
- 处理：`dotnet list package --vulnerable --include-transitive` 定位 → 参照 QAR-R3 §3.2 治理原则（主版本内 patch 级覆盖）→ 提交回归测试（至少 20/20 + 双构建 0 错误）。

### 6.4 历史事项沿用
- KEV 拉取失败隔离、库文件打标回滚、网络回避退：沿用第二/一轮手册 §6。

## 7. 上线检查清单（第三轮增量）

- [ ] `dotnet build` Core / Desktop 均 0 Error
- [ ] `dotnet test` **20/20 通过**（含 KEV 贯通专项 7 例）
- [ ] `dotnet list package --vulnerable --include-transitive`（Core/Tests/Desktop）**零告警**
- [ ] **真实扫描冒烟**：完整更新漏洞库后对含 KEV 目标扫描一次（验证 SQLite 2.1.14 运行时 + KEV 信号贯通）
- [ ] 结果列表 KEV 项同级排序前置（可观察）
- [ ] 打开 KEV 漏洞详情：处置要求/入目录日期/厂商/产品四条信息可见
- [ ] 打开非 KEV 漏洞详情：无 KEV 区、布局与旧版一致
- [ ] 导出 HTML/CSV 验证新列（HTML `KEV已利用`，CSV `KnownExploited`）
- [ ] 打开历史旧存档（无 KEV 字段）：无异常无 UI 闪烁
- [ ] 旧版程序读取新库 / 新版程序读取旧库均无异常（双向兼容，沿用二轮）

---

## 项目经理签收

> **✅ 签收交付**
>
> - 交付物完整：增量构建/发布/产物变化/兼容矩阵/监控/应急/上线清单齐备，与第一、二轮手册构成完整运维基线 v3 ✅
> - 构建与测试声明均经实证：Core/Desktop 编译 0 错误；`dotnet test` 20/20 通过；`dotnet list package --vulnerable --include-transitive` 三项目零告警 ✅
> - 依赖解析版本已核对：SQLitePCLRaw 全家 2.1.14、System.Text.Json 8.0.5，与手册 §3/§4 记录一致 ✅
> - 回滚路径明确：SQLite 异常发布包级回滚（代码零改动）；KEV 信号消失按链路快速定位（库快照 → 更新 → 重扫）✅
> - 兼容矩阵覆盖完整：新旧程序/新旧库双向 + 旧序列化存档互读 ✅
> - 上线清单含真实扫描冒烟（SQLite 2.1.14 原生库运行时验证），风险预案到位 ✅
>
> **签收人：** 项目经理（第三轮） · 2026-12-19
>
> 第三轮 KEV 信号贯通（G10）六阶段门禁全部闭合：需求 ✅ → 设计 ✅ → 编码 ✅ → 测试 ✅（20/20 + 漏洞清零）→ 运维 ✅ 签收。