using System;
using System.Collections.Generic;
using System.Linq;

namespace NetSecurityScanner.Core.Models
{
    /// <summary>
    /// 一次扫描会话（单机或批量）的持久化快照。
    /// </summary>
    public class CameraScanSession
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public DateTime Timestamp { get; set; } = DateTime.Now;
        public string Mode { get; set; } = "single";       // single / batch
        public string TargetSummary { get; set; } = "";     // 单机 IP 或 "批量 N 个目标"
        public string OptionsSummary { get; set; } = "";    // 完整/快速 + 品牌 + 是否含弱口令
        public List<CameraHostSnapshot> Hosts { get; set; } = new();
        public bool Authorized { get; set; }                // 是否勾选过弱口令授权

        public int TotalFindings => Hosts.Sum(h => h.Findings.Count);
        public int CriticalFindings => Hosts.Sum(h => h.Findings.Count(f => f.Severity == "Critical"));
        public int HighFindings => Hosts.Sum(h => h.Findings.Count(f => f.Severity == "High"));
        public int OnlineHosts => Hosts.Count(h => h.Reachable);
    }

    /// <summary>
    /// 会话中的单台主机快照。
    /// </summary>
    public class CameraHostSnapshot
    {
        public string IpAddress { get; set; } = "";
        public bool Reachable { get; set; }
        public string Vendor { get; set; } = "";
        public string FirmwareVersion { get; set; } = "";
        public string OverallRiskLevel { get; set; } = "Info";
        public string RiskScore { get; set; } = "100";
        public List<CameraFindingSnapshot> Findings { get; set; } = new();

        public static CameraHostSnapshot From(CameraHostResult hr)
        {
            var snap = new CameraHostSnapshot { IpAddress = hr.IpAddress, Reachable = hr.IsReachable };
            if (hr.Result != null)
            {
                snap.Vendor = hr.Result.Target.DetectedVendor;
                snap.FirmwareVersion = hr.Result.Target.FirmwareVersion;
                snap.OverallRiskLevel = hr.Result.OverallRiskLevel;
                snap.RiskScore = hr.Result.RiskScore;
                snap.Findings = hr.Result.Findings.Select(CameraFindingSnapshot.From).ToList();
            }
            return snap;
        }

        public static CameraHostSnapshot FromResult(CameraScanResult r)
        {
            var hr = new CameraHostResult { IpAddress = r.Target.IpAddress, Result = r };
            return From(hr);
        }
    }

    /// <summary>
    /// 单条漏洞快照，携带稳定指纹用于跨会话差异比对。
    /// </summary>
    public class CameraFindingSnapshot
    {
        public string Key { get; set; } = "";   // 指纹：CVE + 名称 + 检测方式
        public string CveId { get; set; } = "";
        public string Name { get; set; } = "";
        public string Severity { get; set; } = "";
        public double CvssScore { get; set; }
        public string DetectionMethod { get; set; } = "";
        public string Evidence { get; set; } = "";
        public string Remedy { get; set; } = "";
        public string Description { get; set; } = "";

        public static CameraFindingSnapshot From(CameraVulnFinding f) => new()
        {
            Key = BuildKey(f),
            CveId = f.CveId ?? "",
            Name = f.Name ?? "",
            Severity = f.Severity ?? "",
            CvssScore = f.CvssScore,
            DetectionMethod = f.DetectionMethod ?? "",
            Evidence = f.Evidence ?? "",
            Remedy = f.Remedy ?? "",
            Description = f.Description ?? ""
        };

        public static string BuildKey(CameraVulnFinding f)
        {
            var cve = string.IsNullOrWhiteSpace(f.CveId) ? f.Name : f.CveId;
            return $"{cve}|{f.Name}|{f.DetectionMethod}".Trim().ToLowerInvariant();
        }
    }

    /// <summary>
    /// 会话索引项（列表展示用，避免加载全文）。
    /// </summary>
    public class CameraSessionIndexItem
    {
        public string Id { get; set; } = "";
        public DateTime Timestamp { get; set; }
        public string Mode { get; set; } = "single";
        public string TargetSummary { get; set; } = "";
        public int HostCount { get; set; }
        public int TotalFindings { get; set; }
        public int CriticalFindings { get; set; }
        public int HighFindings { get; set; }
        public string FilePath { get; set; } = "";
    }

    /// <summary>
    /// 两次会话的差异对比结果。
    /// </summary>
    public class CameraScanDiff
    {
        public string OlderSessionId { get; set; } = "";
        public string NewerSessionId { get; set; } = "";
        public DateTime OlderTime { get; set; }
        public DateTime NewerTime { get; set; }

        /// <summary>新增漏洞（新会话有、旧会话无）。</summary>
        public List<DiffFinding> Added { get; } = new();
        /// <summary>已修复（旧会话有、新会话无）。</summary>
        public List<DiffFinding> Fixed { get; } = new();
        /// <summary>仍存在（两次都有）。</summary>
        public List<DiffFinding> Persisting { get; } = new();

        public int OldScore { get; set; }
        public int NewScore { get; set; }
        public int ScoreDelta => NewScore - OldScore;
    }

    public class DiffFinding
    {
        public string IpAddress { get; set; } = "";
        public string CveId { get; set; } = "";
        public string Name { get; set; } = "";
        public string Severity { get; set; } = "";
        public double CvssScore { get; set; }
    }

    /// <summary>
    /// 资产台账条目（按 IP 归并多会话）。
    /// </summary>
    public class CameraAssetRecord
    {
        public string IpAddress { get; set; } = "";
        public string Vendor { get; set; } = "";
        public DateTime FirstSeen { get; set; }
        public DateTime LastSeen { get; set; }
        public int ScanCount { get; set; }
        public string LatestRiskLevel { get; set; } = "Info";
        public string LatestScore { get; set; } = "100";
        public int LatestFindingCount { get; set; }
        /// <summary>最近若干次评分趋势（旧→新）。</summary>
        public List<int> ScoreTrend { get; } = new();
    }
}
