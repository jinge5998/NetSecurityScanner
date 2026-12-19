using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using NetSecurityScanner.Core.Services;
using NetSecurityScanner.Models;
using NetSecurityScanner.Services;
using Xunit;

namespace NetSecurityScanner.Core.Tests;

/// <summary>
/// CISA KEV 已知被利用信号贯通测试（第三轮 G10）
/// 验证 KEV 信号从本地库条目 → 扫描结果模型 → HTML/CSV 报告的完整链路
/// </summary>
public class KevVisibilityTests
{
  /// <summary>构造含 KEV 打标的本地库条目</summary>
  private static LocalVulnerabilityEntry BuildKevEntry(string cveId, bool isKnownExploited)
  {
    return new LocalVulnerabilityEntry
    {
      Id = cveId,
      CveId = cveId,
      Title = $"测试漏洞 {cveId}",
      Description = "测试描述",
      Severity = "高危",
      Solution = "升级到最新版本",
      ReferenceUrl = $"https://nvd.nist.gov/vuln/detail/{cveId}",
      Source = "CISA-TEST",
      IsKnownExploited = isKnownExploited,
      KevRequiredAction = isKnownExploited ? "Apply vendor patches." : string.Empty,
      KevAddedDate = isKnownExploited ? new DateTime(2026, 12, 18) : null,
      KevVendor = isKnownExploited ? "Acronis" : string.Empty,
      KevProduct = isKnownExploited ? "Acronis Backup" : string.Empty
    };
  }

  private static PortInfo BuildPortInfo() => new PortInfo
  {
    PortNumber = 443,
    Service = "https",
    ServiceDetails = "https"
  };

  [Fact]
  public void MapEntryToResult_KevEntry_MapsAllKevFields()
  {
    // Given 一条 KEV 命中条目
    var entry = BuildKevEntry("CVE-2026-152070", isKnownExploited: true);

    // When 映射到扫描结果
    var result = VulnerabilityScanner.CreateFromLocalLibraryEntry(entry, BuildPortInfo(), "192.0.2.1");

    // Then KEV 信号完整性贯通
    Assert.True(result.IsKnownExploited);
    Assert.Equal("Apply vendor patches.", result.KevRequiredAction);
    Assert.Equal(new DateTime(2026, 12, 18), result.KevAddedDate);
    Assert.Equal("Acronis", result.KevVendor);
    Assert.Equal("Acronis Backup", result.KevProduct);
    // 既有字段不回归
    Assert.Equal("测试漏洞 CVE-2026-152070", result.Name);
    Assert.Equal("高危", result.RiskLevel);
    Assert.Equal(443, result.Port);
    Assert.Equal("https", result.Service);
  }

  [Fact]
  public void MapEntryToResult_NonKevEntry_UsesDefaultValues()
  {
    // Given 一条非 KEV 条目
    var entry = BuildKevEntry("CVE-2026-152079", isKnownExploited: false);

    // When 映射到扫描结果
    var result = VulnerabilityScanner.CreateFromLocalLibraryEntry(entry, BuildPortInfo(), "192.0.2.2");

    // Then KEV 字段为默认值，无异常
    Assert.False(result.IsKnownExploited);
    Assert.Equal(string.Empty, result.KevRequiredAction);
    Assert.Null(result.KevAddedDate);
    Assert.Equal(string.Empty, result.KevVendor);
    Assert.Equal(string.Empty, result.KevProduct);
  }

  [Fact]
  public void SerializeHtml_ContainsKevColumnAndMarkers()
  {
    // Given 一个含 KEV + 非 KEV 两种结果的扫描结果
    var scanResult = new CompleteScanResult
    {
      TargetIp = "198.51.100.1",
      ScanType = "专家模式",
      ScanTime = DateTime.Now,
      ScanDuration = 15.0,
      RiskLevel = "高危",
      PortScanResults = new List<PortScanResult>(),
      VulnerabilityResults = new List<VulnerabilityResult>
      {
        VulnerabilityScanner.CreateFromLocalLibraryEntry(BuildKevEntry("CVE-2026-152070", true), BuildPortInfo(), "198.51.100.1"),
        VulnerabilityScanner.CreateFromLocalLibraryEntry(BuildKevEntry("CVE-2026-152079", false), BuildPortInfo(), "198.51.100.1")
      }
    };

    var html = ScanReportExporter.SerializeHtml(scanResult);

    // Then HTML 含 KEV 列头与命中标记
    Assert.Contains("KEV已利用", html);
    Assert.Contains("✅ 是", html);
    Assert.Contains("CVE-2026-152070", html);
  }

  [Fact]
  public void SerializeCsv_ContainsKevColumn()
  {
    // Given 一个含 KEV + 非 KEV 结果的扫描结果
    var scanResult = new CompleteScanResult
    {
      TargetIp = "198.51.100.1",
      ScanType = "专家模式",
      ScanTime = DateTime.Now,
      ScanDuration = 15.0,
      RiskLevel = "高危",
      PortScanResults = new List<PortScanResult>(),
      VulnerabilityResults = new List<VulnerabilityResult>
      {
        VulnerabilityScanner.CreateFromLocalLibraryEntry(BuildKevEntry("CVE-2026-152070", true), BuildPortInfo(), "198.51.100.1"),
        VulnerabilityScanner.CreateFromLocalLibraryEntry(BuildKevEntry("CVE-2026-152079", false), BuildPortInfo(), "198.51.100.1")
      }
    };

    var csv = ScanReportExporter.SerializeCsv(scanResult);

    // Then CSV 含 KnownExploited 列头及 True/False 标记
    Assert.Contains("KnownExploited", csv);
    var lines = csv.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
    Assert.Contains(lines, l => l.Contains("CVE-2026-152070") && l.EndsWith(",True"));
    Assert.Contains(lines, l => l.Contains("CVE-2026-152079") && l.EndsWith(",False"));
  }

  [Fact]
  public void OldSerializedJson_DeserializesWithoutKevFields_NoException()
  {
    // Given 无 KEV 字段的旧序列化 JSON（兼容性验证）
    const string oldJson = "{\"Id\":1,\"Name\":\"旧漏洞\",\"RiskLevel\":\"中危\",\"CveId\":\"CVE-2019-0001\",\"Description\":\"旧数据\",\"Solution\":\"旧方案\"}";

    // When 反序列化为 VulnerabilityResult
    var result = JsonSerializer.Deserialize<VulnerabilityResult>(oldJson);

    // Then 无异常且 KEV 字段为默认值
    Assert.NotNull(result);
    Assert.False(result!.IsKnownExploited);
    Assert.Equal(string.Empty, result.KevRequiredAction);
    Assert.Null(result.KevAddedDate);
  }

  [Fact]
  public void SortWeighting_SameRiskLevel_KevFirst()
  {
    // Given 同风险等级的任务项：1 个 KEV、1 个非 KEV
    var kev = new VulnerabilityResult { Name = "KEV项", RiskLevel = "高危", IsKnownExploited = true };
    var nonKev = new VulnerabilityResult { Name = "普通项", RiskLevel = "高危", IsKnownExploited = false };
    var riskOrder = new Dictionary<string, int> { { "严重", 0 }, { "高危", 1 }, { "中危", 2 }, { "低危", 3 }, { "信息", 4 } };

    // When 采用与 ExpertModeWindow 一致的排序加权
    var sorted = new List<VulnerabilityResult> { nonKev, kev }
      .OrderBy(v => riskOrder.ContainsKey(v.RiskLevel) ? riskOrder[v.RiskLevel] : 5)
      .ThenByDescending(v => v.IsKnownExploited)
      .ToList();

    // Then KEV 项稳定前置
    Assert.Equal("KEV项", sorted[0].Name);
    Assert.Equal(2, sorted.Count);
  }

  [Fact]
  public void SerializeHtml_EscapesSpecialCharsInVulnFields_NoXssInjection()
  {
    // Given 漏洞名/描述含 HTML 特殊字符（模拟目标/第三方注入载荷）
    var scanResult = new CompleteScanResult
    {
      TargetIp = "198.51.100.9",
      ScanType = "专家模式",
      ScanTime = DateTime.Now,
      ScanDuration = 5.0,
      RiskLevel = "高危",
      PortScanResults = new List<PortScanResult>(),
      VulnerabilityResults = new List<VulnerabilityResult>
      {
        new VulnerabilityResult
        {
          Name = "<script>alert('xss')</script>",
          RiskLevel = "高危",
          Port = 8443,
          Service = "https\"&<>",
          CveId = "CVE-2026-TEST99",
          Description = "<img src=x onerror=alert(1)> & ' 引号 \" 双引号",
          Solution = "升级"
        }
    }
    };

    var html = ScanReportExporter.SerializeHtml(scanResult);

    // Then 攻击载荷已被 HTML 实体化：原始可执行标签序列不存在，实体化序列存在
    Assert.DoesNotContain("<script>alert", html);
    Assert.DoesNotContain("<img src=x onerror=alert(1)>", html);
    Assert.Contains("&lt;script&gt;", html);
    Assert.Contains("&lt;img src=x onerror=alert(1)&gt;", html);
    Assert.Contains("&amp;", html);
  }
}