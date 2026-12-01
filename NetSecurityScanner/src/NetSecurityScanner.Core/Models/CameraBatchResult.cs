using System;
using System.Collections.Generic;
using System.Linq;

namespace NetSecurityScanner.Core.Models
{
    /// <summary>
    /// 单个主机的批量扫描结果。
    /// </summary>
    public class CameraHostResult
    {
        public string IpAddress { get; set; } = string.Empty;
        public CameraScanResult? Result { get; set; }
        public bool Succeeded => Result != null;
        public string? Error { get; set; }
        public TimeSpan Elapsed { get; set; }
        public bool Cancelled { get; set; }

        public int FindingCount => Result?.Findings.Count ?? 0;
        public string OverallRiskLevel => Result?.OverallRiskLevel ?? "Info";
        public bool IsReachable => Result?.Target.IsReachable ?? false;
        public string Vendor => Result?.Target.DetectedVendor ?? string.Empty;
    }

    /// <summary>
    /// 批量扫描的汇总结果。
    /// </summary>
    public class CameraBatchResult
    {
        public DateTime StartedAt { get; set; } = DateTime.Now;
        public DateTime FinishedAt { get; set; } = DateTime.Now;
        public List<CameraHostResult> Hosts { get; set; } = new();
        public bool Cancelled { get; set; }

        public TimeSpan Duration => FinishedAt - StartedAt;

        public int Total => Hosts.Count;
        public int OnlineCount => Hosts.Count(h => h.IsReachable);
        public int HostsWithFindings => Hosts.Count(h => h.FindingCount > 0);
        public int TotalFindings => Hosts.Sum(h => h.FindingCount);
        public int CriticalFindings => Hosts.Sum(h => h.Result?.CriticalCount ?? 0);
        public int HighFindings => Hosts.Sum(h => h.Result?.HighRiskCount ?? 0);

        /// <summary>按风险等级排序（Critical 优先）。</summary>
        public List<CameraHostResult> Ordered()
        {
            int Rank(string lvl) => lvl switch
            {
                "Critical" => 4,
                "High" => 3,
                "Medium" => 2,
                "Low" => 1,
                _ => 0
            };
            return Hosts
                .OrderByDescending(h => Rank(h.OverallRiskLevel))
                .ThenByDescending(h => h.FindingCount)
                .ToList();
        }
    }
}
