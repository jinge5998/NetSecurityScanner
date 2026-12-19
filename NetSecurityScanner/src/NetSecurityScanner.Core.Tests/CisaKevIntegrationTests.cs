using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using NetSecurityScanner.Models;
using Xunit;

namespace NetSecurityScanner.Core.Tests;

/// <summary>
/// CISA KEV 已知被利用漏洞目录集成测试（第二轮 G9）
/// </summary>
public class CisaKevIntegrationTests
{
  /// <summary>真实 CISA KEV 响应片段的字段子集（首字母大写字段 + 日期）</summary>
  private const string RealKevJson = @"{
        ""title"": ""CISA Catalog of Known Exploited Vulnerabilities"",
        ""catalogVersion"": ""2026.12.18"",
        ""count"": 1861,
        ""catalogLastUpdated"": ""2026-12-18T00:00:00"",
        ""vulnerabilities"": [
            {
                ""cveID"": ""CVE-2026-152070"",
                ""vendorProject"": ""Acronis"",
                ""product"": ""Acronis Backup"",
                ""vulnerabilityName"": ""Acronis Backup Improper Authorization"",
                ""shortDescription"": ""Acronis Backup plugin for cPanel & WHM contains an improper authorization vulnerability."",
                ""requiredAction"": ""Apply mitigations in accordance with vendor instructions."",
                ""dateAdded"": ""2026-12-18""
            },
            {
                ""cveID"": ""CVE-2026-152079"",
                ""vendorProject"": ""Acronis"",
                ""product"": ""Acronis Backup"",
                ""vulnerabilityName"": ""Acronis Backup OS Command Injection"",
                ""shortDescription"": ""Acronis Backup plugin for cPanel & WHM contains an OS command injection vulnerability."",
                ""requiredAction"": ""Apply vendor patches."",
                ""dateAdded"": ""2026-12-18""
            }
        ]
    }";

  [Fact]
  public void KevApiResponse_ParsesRealSchema()
  {
    // Given 真实 CISA KEV JSON 字段子集
    var doc = JsonDocument.Parse(RealKevJson);

    // When 按首字母大写字段反序列化
    var response = doc.RootElement.Deserialize<NetSecurityScanner.Services.CisaKevApiResponse>(new JsonSerializerOptions
    {
      PropertyNameCaseInsensitive = true
    });

    // Then 目录版本与条目数正确解析
    Assert.NotNull(response);
    Assert.Equal("2026.12.18", response!.CatalogVersion);
    Assert.Equal(1861, response.Count);
    Assert.Equal(2, response.Vulnerabilities.Count);
  }

  [Fact]
  public void KevItem_ContainsRequiredFields()
  {
    // Given 目录版本字段
    var response = JsonSerializer.Deserialize<NetSecurityScanner.Services.CisaKevApiResponse>(RealKevJson);

    // When 取第一条
    var item = response!.Vulnerabilities[0];

    // Then 字段完整映射
    Assert.Equal("CVE-2026-152070", item.CveID);
    Assert.Equal("Acronis", item.VendorProject);
    Assert.Equal("Acronis Backup", item.Product);
    Assert.Equal("2026-12-18", item.DateAdded);
    Assert.False(string.IsNullOrEmpty(item.RequiredAction));
  }

  [Fact]
  public void LocalEntry_KevFields_DefaultValues_WhenAbsent()
  {
    // Given 不含 KEV 字段的旧库 JSON
    var oldJson = @"{
            ""id"": ""CVE-2026-152070"",
            ""cveId"": ""CVE-2026-152070"",
            ""title"": ""旧库条目"",
            ""riskLevel"": ""高"",
            ""cvssScore"": 9.8
        }";

    // When 反序列化（向后兼容）
    var entry = JsonSerializer.Deserialize<LocalVulnerabilityEntry>(oldJson);

    // Then 正常加载且 KEV 字段为默认值
    Assert.NotNull(entry);
    Assert.Equal("CVE-2026-152070", entry!.CveId);
    Assert.False(entry.IsKnownExploited);
    Assert.Null(entry.KevAddedDate);
    Assert.Equal(string.Empty, entry.KevRequiredAction);
    Assert.Equal(string.Empty, entry.KevVendor);
    Assert.Equal(string.Empty, entry.KevProduct);
  }

  [Fact]
  public void LocalEntry_KevFields_SerializeRoundTrip()
  {
    // Given 命中 KEV 的条目
    var entry = new LocalVulnerabilityEntry
    {
      Id = "CVE-2026-152070",
      CveId = "CVE-2026-152070",
      Title = "已知被利用漏洞",
      IsKnownExploited = true,
      KevAddedDate = new DateTime(2026, 12, 18),
      KevVendor = "Acronis",
      KevProduct = "Acronis Backup",
      KevRequiredAction = "Apply mitigations."
    };

    // When 序列化后反序列化
    var json = JsonSerializer.Serialize(entry);
    var restored = JsonSerializer.Deserialize<LocalVulnerabilityEntry>(json);

    // Then 打标信息完整保留
    Assert.NotNull(restored);
    Assert.True(restored!.IsKnownExploited);
    Assert.Equal(entry.KevAddedDate, restored.KevAddedDate);
    Assert.Equal("Acronis", restored.KevVendor);
    Assert.Equal("Acronis Backup", restored.KevProduct);
    Assert.Equal("Apply mitigations.", restored.KevRequiredAction);
  }

  [Fact]
  public void LocalEntry_RiskLevel_Unchanged_ByKevFields()
  {
    // Given 设置 KEV 标记
    var entry = new LocalVulnerabilityEntry
    {
      CveId = "CVE-2026-152070",
      RiskLevel = "高",
      Severity = "高危",
      CvssScore = 9.8,
      IsKnownExploited = true
    };

    // Then KEV 标记不改写既有风险判定（US-K3）
    Assert.Equal("高", entry.RiskLevel);
    Assert.Equal("高危", entry.Severity);
    Assert.Equal(9.8, entry.CvssScore);
  }

  [Fact]
  public void LocalEntry_KevMatching_NormalizesCveCase()
  {
    // Given KEV 目录中的 CVE 全大写、本地条目小写
    var kevItems = new List<NetSecurityScanner.Services.CisaKevItem>
        {
            new() { CveID = "CVE-2026-152070", VendorProject = "Acronis", Product = "Acronis Backup" }
        };
    var entries = new List<LocalVulnerabilityEntry>
        {
            new() { CveId = "cve-2026-152070", RiskLevel = "高" },
            new() { CveId = "CVE-0000-1234567", RiskLevel = "中" }
        };

    // When 同款归一匹配（Trim + ToUpperInvariant）
    var matched = entries.Count(e => kevItems.Any(k =>
        string.Equals(k.CveID?.Trim(), e.CveId?.Trim().ToUpperInvariant(), StringComparison.OrdinalIgnoreCase)));

    // Then 仅大小写不同的命中；不存在的 CVE 不命中
    Assert.Equal(1, matched);
  }
}