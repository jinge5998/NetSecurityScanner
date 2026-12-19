using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;
using NetSecurityScanner.Core.Services;
using NetSecurityScanner.Models;
using NetSecurityScanner.Services;
using NetSecurityScanner.Utils;
using Xunit;

namespace NetSecurityScanner.Core.Tests;

/// <summary>
/// CSV 公式注入（CWE-1236）防护测试（第七轮完善批次 R3-CSV-EXT）
/// 验证全部 7 条 CSV 导出通道均能中和以 = + - @ \t \r 开头的恶意字段，
/// 防止 Excel/WPS 打开时执行公式。
/// 覆盖通道：ScanReportExporter / ScanExportService（R3-CSV 已含）
/// ExpertResultExportFormatter / ReportGenerator / PluginSecurityService（R3-CSV-EXT 新增）。
/// </summary>
public class CsvFormulaInjectionTests
{
  private static readonly string[] FormulaPayloads =
  {
    "=HYPERLINK(\"http://evil/steal\",\"点我\")",
    "+cmd|' /C calc.exe'!A0",
    "-2+3+cmd|' /C whoami'!A0",
    "@SUM(1+1)",
    "\t=1+1",
    "\r=AB2"
  };

  [Fact]
  public void CsvEscape_FormulaPrefix_NeutralizedWithLeadingApostrophe()
  {
    // Given 典型的 CVE/SMB/HTTP 攻击载荷注入片段（以公式敏感字符开头）
    foreach (var payload in FormulaPayloads)
    {
      // When 经 ScanReportExporter 转义
      var escaped = ScanReportExporter.CsvEscape(payload);

      // Then 单元格首字符不再是公式敏感字符：
      //  纯文本载荷 → 暴露首字符为单引号（中和）
      //  含逗号/引号载荷 → 走 RFC 包裹，包裹引号后紧跟单引号（中和）
      Assert.True(
        escaped.StartsWith("'") || escaped.StartsWith("\"'"),
        $"CWE-1236 未中和: {payload} -> {escaped}");
      Assert.False(escaped.TrimStart('"').StartsWith("="));
      Assert.False(escaped.TrimStart('"').StartsWith("+"));
      Assert.False(escaped.TrimStart('"').StartsWith("@"));
    }
  }

  [Fact]
  public void CsvEscape_FormulaPrefix_WholeRowCannotReconstructFormula()
  {
    // Given 构造含攻击载荷的漏洞行
    var scanResult = new CompleteScanResult
    {
      TargetIp = "192.0.2.1",
      ScanType = "专家模式",
      ScanTime = System.DateTime.Now,
      ScanDuration = 5.0,
      RiskLevel = "高危",
      PortScanResults = new List<PortScanResult>(),
      VulnerabilityResults = new List<VulnerabilityResult>
      {
        new VulnerabilityResult
        {
          Id = 1,
          Name = "CVE-2026-craft",
          RiskLevel = "高危",
          CveId = "CVE-2026-craft",
          Service = "http",
          Description = "=cmd|' /C calc.exe'!A0",
          Solution = "=HYPERLINK(\"http://evil\",\"升级\")"
        }
      }
    };

    // When 整表序列化
    var csv = ScanReportExporter.SerializeCsv(scanResult);

    // Then 表格内绝不出现裸公式形态（=cmd 或 =HYPERLINK 不允许作为单元格起始）
    Assert.Contains("'=cmd|' /C calc.exe'!A0", csv);
    Assert.Contains("'=HYPERLINK(\"\"http://evil\"\",\"\"升级\"\")", csv);
    Assert.DoesNotContain(",=cmd|", csv);
    Assert.DoesNotContain(",=HYPERLINK(", csv);
  }

  [Fact]
  public void CsvEscape_CommaContainingFormula_NeutralizedAndQuoted()
  {
    // Given 公式载荷同时含逗号（需双引号包裹）
    const string payload = "=cmd|'/C powershell -NoP -c \"x\"'!A0,";

    // When 转义
    var escaped = ScanReportExporter.CsvEscape(payload);

    // Then 外层 RFC 双引号 + 次层中和单引号；闭合正确
    Assert.StartsWith("\"'", escaped);
    Assert.EndsWith("\"", escaped);
    Assert.Equal("\"'=cmd|'/C powershell -NoP -c \"\"x\"\"'!A0,\"", escaped);
  }

  [Fact]
  public void ScanExportService_CsvFormulaPrefix_NeutralizedViaPublicExport()
  {
    // Given 通用通道导出服务 + 漏洞描述含公式载荷
    var service = new ScanExportService();
    var vulns = new List<VulnerabilityResult>
    {
      new VulnerabilityResult
      {
        Id = 1,
        Target = "192.0.2.1",
        Port = 445,
        Name = "@SUM(1+1)",
        CveId = "CVE-2026-craft",
        RiskLevel = "高危",
        Service = "smb",
        Description = "=cmd|' /C calc.exe'!A0"
      }
    };

    // When 导出
    var csv = service.ExportToCsv(new List<PortScanResult>(), vulns, new ExportOptions());

    // Then 公式前缀被中和，裸公式形态不存在
    Assert.Contains("'@SUM(1+1)", csv);
    Assert.Contains("'=cmd|' /C calc.exe'!A0", csv);
    Assert.DoesNotContain(",=cmd|", csv);
    Assert.DoesNotContain(",@SUM(1+1)", csv);
  }

  [Fact]
  public void CsvEscape_NormalText_Unchanged()
  {
    // Given 正常文本（无公式敏感前缀、无特殊字符）
    const string normal = "Apache 2.4.41 存在路径遍历";

    // When 转义
    var escaped = ScanReportExporter.CsvEscape(normal);

    // Then 原文不变（防护不干扰正常内容）
    Assert.Equal(normal, escaped);
  }

  [Fact]
  public void CsvEscape_LeadingDashValidEntry_Neutralized()
  {
    // Given 以短横线开头的条目（如命令行类描述）
    const string payload = "-s -X GET http://127.0.0.1";

    // When 转义
    var escaped = ScanReportExporter.CsvEscape(payload);

    // Then 首字符被中和，内容无截断
    Assert.StartsWith("'", escaped);
    Assert.Equal("'" + payload, escaped);
  }

  // ========== R3-CSV-EXT：新增 3 条导出通道 ==========

  [Theory]
  [InlineData("=HYPERLINK(\"http://evil\",\"点我\")")]
  [InlineData("+cmd|' /C calc.exe'!A0")]
  [InlineData("-2+3+cmd|' /C whoami'!A0")]
  [InlineData("@SUM(1+1)")]
  [InlineData("\t=1+1")]
  public void ExpertResultExportFormatter_EscapeCsvField_NeutralizesFormula(string payload)
  {
    // When 专家模式结果区导出通道的字段转义
    var escaped = ExpertResultExportFormatter.EscapeCsvField(payload);

    // Then 首字符被中和；纯文本载荷 → 单引号前缀，含分隔符载荷 → 引号包裹内单引号
    Assert.True(
      escaped.StartsWith("'") || escaped.StartsWith("\"'"),
      $"CWE-1236 未中和: {payload} -> {escaped}");
    Assert.False(escaped.TrimStart('"').StartsWith("="));
    Assert.False(escaped.TrimStart('"').StartsWith("+"));
    Assert.False(escaped.TrimStart('"').StartsWith("-"));
    Assert.False(escaped.TrimStart('"').StartsWith("@"));
  }

  [Fact]
  public void ExpertResultExportFormatter_BuildCsv_WholeTableNeutralized()
  {
    // Given 专家模式导出数据中端口/漏洞描述含公式载荷
    var ports = new List<PortScanResult>
    {
      new PortScanResult { TargetIp = "192.0.2.1", PortNumber = 80, Status = "开放", Service = "http", ServiceVersion = "=cmd|' /C calc.exe'!A0" }
    };
    var vulns = new List<VulnerabilityResult>
    {
      new VulnerabilityResult { Target = "192.0.2.1", Port = 445, Service = "smb", RiskLevel = "高危", CveId = "@SUM(1+1)", Description = "=HYPERLINK(\"http://evil\",\"点我\")" }
    };

    // When 生成整表 CSV
    var csv = ExpertResultExportFormatter.BuildCsv(ports, vulns);

    // Then 无裸公式形态
    Assert.Contains("'=cmd|' /C calc.exe'!A0", csv);
    Assert.Contains("'@SUM(1+1)", csv);
    Assert.DoesNotContain(",=cmd|", csv);
    Assert.DoesNotContain(",@SUM(1+1)", csv);
  }

  [Fact]
  public void ReportGenerator_CsvFormat_NeutralizesFormulaInPortsAndVulns()
  {
    // Given ReportFormat.Csv 通道：端口行 Service 与漏洞行描述含公式载荷
    var ports = new List<PortScanResult>
    {
      new PortScanResult { PortNumber = 445, Status = "开放", Service = "@SUM(1+1)" }
    };
    var vulns = new List<VulnerabilityResult>
    {
      new VulnerabilityResult
      {
        Name = "恶意描述", RiskLevel = "高危", Port = 445, Service = "smb",
        CveId = "CVE-2026-craft", DetectionMethod = "banner", Description = "=cmd|' /C calc.exe'!A0"
      }
    };

    // When 生成 CSV 报告
    var csv = ReportGenerator.GenerateReport(ports, vulns, new List<RiskAssessmentItem>(), "192.0.2.1", ReportFormat.Csv);

    // Then 端口行与漏洞行的公式前缀均被中和
    Assert.Contains("'@SUM(1+1)", csv);
    Assert.Contains("'=cmd|' /C calc.exe'!A0", csv);
    Assert.DoesNotContain(",=cmd|", csv);
    Assert.DoesNotContain(",@SUM(1+1)", csv);
  }

  [Fact]
  public async Task PluginSecurityService_ExportAuditCsv_NeutralizesFormulaInDetail()
  {
    // Given 插件审计目录中的今日审计条目含公式载荷（Detail/IpAddress 字段）
    var auditDir = Path.Combine(Path.GetTempPath(), $"audit_test_{System.Guid.NewGuid():N}");
    Directory.CreateDirectory(auditDir);
    try
    {
      var todayFile = Path.Combine(auditDir, System.DateTime.Now.ToString("yyyyMMdd") + ".json");
      var payload = "=cmd|' /C calc.exe'!A0";
      var line = $"{{\"Timestamp\":\"{System.DateTime.Now:O}\",\"Operator\":\"admin\",\"PluginId\":\"p1\",\"Action\":\"Execute\",\"Result\":\"Success\",\"Detail\":\"{payload}\",\"IpAddress\":\"@1+1\"}}";
      await File.WriteAllTextAsync(todayFile, line + "\n");

      var service = new PluginSecurityService(
        Path.Combine(auditDir, "PluginPolicy.json"),
        auditDir);
      var outPath = Path.Combine(auditDir, "audit_export.csv");

      // When 导出审计 CSV
      var count = await service.ExportAuditCsvAsync(System.DateTime.Now, System.DateTime.Now, outPath);

      // Then 条目被写出且公式被中和
      Assert.True(count >= 1);
      var csv = await File.ReadAllTextAsync(outPath);
      Assert.Contains("'=cmd|' /C calc.exe'!A0", csv);
      Assert.Contains("'@1+1", csv);
      Assert.DoesNotContain(",=cmd|", csv);
      Assert.DoesNotContain(",@1+1", csv);
    }
    finally
    {
      if (Directory.Exists(auditDir))
      {
        try { Directory.Delete(auditDir, recursive: true); } catch { /* 清理失败不阻塞测试结论 */ }
      }
    }
  }

  // ========== R3-CSV-CON：共享实现聚合层 ==========

  [Theory]
  [InlineData("=HYPERLINK(\"http://evil\",\"点我\")")]
  [InlineData("+cmd|' /C calc.exe'!A0")]
  [InlineData("-2+3+cmd|' /C whoami'!A0")]
  [InlineData("@SUM(1+1)")]
  [InlineData("\t=1+1")]
  [InlineData("\r=AB2")]
  public void CsvEscaper_Escape_NeutralizesFormula(string payload)
  {
    // When 单一共享实现层转义
    var escaped = CsvEscaper.Escape(payload);

    // Then 首字符被中和
    Assert.True(
      escaped.StartsWith("'") || escaped.StartsWith("\"'"),
      $"CWE-1236 未中和: {payload} -> {escaped}");
    Assert.DoesNotContain(",=" + payload, escaped + ",");
    Assert.DoesNotContain(",@" + payload, escaped + ",");
  }

  [Fact]
  public void CsvEscaper_Escape_MatchesPublicChannelOutput()
  {
    // Given 多种负载（纯文本 / 公式前缀 / 含逗号引号换行）
    var samples = new[]
    {
      "正常文本",
      "=HYPERLINK(\"http://evil\",\"点我\")",
      "=cmd|'/C x'!A0,",
      "含,逗号",
      "含\"引号\"",
      "含\n换行",
      null,
      ""
    };

    // When 同一输入分别经共享实现与两个公共通道
    foreach (var s in samples)
    {
      var shared = CsvEscaper.Escape(s);
      // Then 公共通道输出与共享实现完全一致（证明委托收敛、行为无漂移）
      Assert.Equal(shared, ScanReportExporter.CsvEscape(s));
      Assert.Equal(shared, ExpertResultExportFormatter.EscapeCsvField(s ?? ""));
    }
  }
}