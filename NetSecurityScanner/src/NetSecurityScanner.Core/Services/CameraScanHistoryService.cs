using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using NetSecurityScanner.Core.Models;

namespace NetSecurityScanner.Core.Services
{
    /// <summary>
    /// 摄像头扫描历史存储服务。
    /// 会话按「文档/NetSecurityScanner/CameraScans/YYYYMM/」分月保存 JSON，另维护索引文件加速列表；
    /// 支持保留策略（天数 / 会话数）与两次会话差异计算、资产台账归并。
    /// </summary>
    public class CameraScanHistoryService
    {
        private readonly string _rootDir;
        private readonly string _indexPath;
        private readonly object _lock = new();
        private static readonly JsonSerializerOptions JsonOpts = new()
        {
            WriteIndented = true,
            Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        };

        /// <summary>保留天数（默认 180）。</summary>
        public int RetentionDays { get; set; } = 180;
        /// <summary>保留会话数上限（默认 500）。</summary>
        public int RetentionSessions { get; set; } = 500;

        public CameraScanHistoryService(string? rootDir = null)
        {
            _rootDir = rootDir ?? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                "NetSecurityScanner", "CameraScans");
            _indexPath = Path.Combine(_rootDir, "index.json");
            try { Directory.CreateDirectory(_rootDir); } catch { }
        }

        public string RootDirectory => _rootDir;

        // ---------- 写入 ----------
        public CameraScanSession CreateSession(CameraBatchResult batch, string mode, string optionsSummary, bool authorized)
        {
            var session = new CameraScanSession
            {
                Timestamp = DateTime.Now,
                Mode = mode,
                OptionsSummary = optionsSummary,
                Authorized = authorized,
                TargetSummary = mode == "batch"
                    ? $"批量 {batch.Total} 个目标"
                    : (batch.Hosts.FirstOrDefault()?.IpAddress ?? "")
            };
            foreach (var h in batch.Hosts)
                session.Hosts.Add(CameraHostSnapshot.From(h));
            return session;
        }

        public CameraScanSession CreateSingleSession(CameraScanResult result, string optionsSummary, bool authorized)
        {
            var session = new CameraScanSession
            {
                Timestamp = DateTime.Now,
                Mode = "single",
                OptionsSummary = optionsSummary,
                Authorized = authorized,
                TargetSummary = result.Target.IpAddress
            };
            session.Hosts.Add(CameraHostSnapshot.FromResult(result));
            return session;
        }

        public async Task SaveAsync(CameraScanSession session, CancellationToken ct = default)
        {
            var monthDir = Path.Combine(_rootDir, session.Timestamp.ToString("yyyyMM"));
            Directory.CreateDirectory(monthDir);
            var fileName = $"{session.Timestamp:yyyyMMdd_HHmmss}_{session.Id.Substring(0, 8)}.json";
            var filePath = Path.Combine(monthDir, fileName);

            var json = JsonSerializer.Serialize(session, JsonOpts);
            var tmp = filePath + ".tmp";
            await File.WriteAllTextAsync(tmp, json, ct);
            if (File.Exists(filePath)) File.Delete(filePath);
            File.Move(tmp, filePath);

            await UpdateIndexAsync(session, filePath, ct);
        }

        // ---------- 索引 ----------
        public List<CameraSessionIndexItem> LoadIndex()
        {
            try
            {
                if (!File.Exists(_indexPath)) return new List<CameraSessionIndexItem>();
                var json = File.ReadAllText(_indexPath);
                var list = JsonSerializer.Deserialize<List<CameraSessionIndexItem>>(json) ?? new();
                return list.OrderByDescending(x => x.Timestamp).ToList();
            }
            catch
            {
                return new List<CameraSessionIndexItem>();
            }
        }

        private Task UpdateIndexAsync(CameraScanSession session, string filePath, CancellationToken ct)
        {
            // 整个读-改-写在同一锁内完成，避免并发 SaveAsync 相互覆盖丢失索引项。
            lock (_lock)
            {
                var list = LoadIndex();
                list.RemoveAll(x => x.Id == session.Id);
                list.Add(new CameraSessionIndexItem
                {
                    Id = session.Id,
                    Timestamp = session.Timestamp,
                    Mode = session.Mode,
                    TargetSummary = session.TargetSummary,
                    HostCount = session.Hosts.Count,
                    TotalFindings = session.TotalFindings,
                    CriticalFindings = session.CriticalFindings,
                    HighFindings = session.HighFindings,
                    FilePath = filePath
                });

                // 保留策略
                ApplyRetention(list);

                var json = JsonSerializer.Serialize(list.OrderByDescending(x => x.Timestamp).ToList(), JsonOpts);
                var tmp = _indexPath + ".tmp";
                File.WriteAllText(tmp, json);
                // 原子替换：避免 File.Delete + Move 之间的窗口期导致 index.json 缺失
                if (File.Exists(_indexPath))
                    File.Replace(tmp, _indexPath, null);
                else
                    File.Move(tmp, _indexPath);
            }
            return Task.CompletedTask;
        }

        private void ApplyRetention(List<CameraSessionIndexItem> list)
        {
            var cutoff = DateTime.Now.AddDays(-RetentionDays);
            var expired = list.Where(x => x.Timestamp < cutoff).ToList();
            foreach (var e in expired)
            {
                TryDeleteFile(e.FilePath);
                list.Remove(e);
            }
            if (list.Count > RetentionSessions)
            {
                var over = list.OrderByDescending(x => x.Timestamp).Skip(RetentionSessions).ToList();
                foreach (var e in over)
                {
                    TryDeleteFile(e.FilePath);
                    list.Remove(e);
                }
            }
        }

        private static void TryDeleteFile(string path)
        {
            try { if (!string.IsNullOrEmpty(path) && File.Exists(path)) File.Delete(path); } catch { }
        }

        // ---------- 读取 ----------
        public CameraScanSession? LoadSession(CameraSessionIndexItem item)
        {
            try
            {
                if (!File.Exists(item.FilePath)) return null;
                var json = File.ReadAllText(item.FilePath);
                return JsonSerializer.Deserialize<CameraScanSession>(json);
            }
            catch
            {
                return null;
            }
        }

        // ---------- 差异计算 ----------
        public CameraScanDiff DiffSessions(CameraScanSession older, CameraScanSession newer)
        {
            var diff = new CameraScanDiff
            {
                OlderSessionId = older.Id,
                NewerSessionId = newer.Id,
                OlderTime = older.Timestamp,
                NewerTime = newer.Timestamp,
                OldScore = TotalScore(older),
                NewScore = TotalScore(newer)
            };

            foreach (var newHost in newer.Hosts)
            {
                var oldHost = older.Hosts.FirstOrDefault(h => h.IpAddress == newHost.IpAddress);
                var oldKeys = oldHost?.Findings.Select(f => f.Key).ToHashSet() ?? new HashSet<string>();

                foreach (var nf in newHost.Findings)
                {
                    if (oldKeys.Contains(nf.Key))
                        diff.Persisting.Add(ToDiff(newHost.IpAddress, nf));
                    else
                        diff.Added.Add(ToDiff(newHost.IpAddress, nf));
                }
            }

            foreach (var oldHost in older.Hosts)
            {
                var newHost = newer.Hosts.FirstOrDefault(h => h.IpAddress == oldHost.IpAddress);
                var newKeys = newHost?.Findings.Select(f => f.Key).ToHashSet() ?? new HashSet<string>();
                foreach (var of in oldHost.Findings)
                {
                    if (!newKeys.Contains(of.Key))
                        diff.Fixed.Add(ToDiff(oldHost.IpAddress, of));
                }
            }

            return diff;
        }

        private static int TotalScore(CameraScanSession s)
        {
            // 以各主机评分均值作为会话整体评分
            var scores = s.Hosts.Select(h => int.TryParse(h.RiskScore, out var v) ? v : 100).ToList();
            return scores.Count == 0 ? 100 : (int)scores.Average();
        }

        private static DiffFinding ToDiff(string ip, CameraFindingSnapshot f) => new()
        {
            IpAddress = ip,
            CveId = f.CveId,
            Name = f.Name,
            Severity = f.Severity,
            CvssScore = f.CvssScore
        };

        // ---------- 资产台账 ----------
        public List<CameraAssetRecord> BuildAssetLedger(int maxSessions = 50)
        {
            var index = LoadIndex().Take(maxSessions).OrderBy(x => x.Timestamp).ToList();
            var map = new Dictionary<string, CameraAssetRecord>(StringComparer.Ordinal);

            foreach (var item in index)
            {
                var session = LoadSession(item);
                if (session == null) continue;
                foreach (var h in session.Hosts)
                {
                    if (!map.TryGetValue(h.IpAddress, out var rec))
                    {
                        rec = new CameraAssetRecord
                        {
                            IpAddress = h.IpAddress,
                            FirstSeen = session.Timestamp
                        };
                        map[h.IpAddress] = rec;
                    }
                    rec.ScanCount++;
                    rec.LastSeen = session.Timestamp;
                    rec.Vendor = string.IsNullOrEmpty(h.Vendor) ? rec.Vendor : h.Vendor;
                    rec.LatestRiskLevel = h.OverallRiskLevel;
                    rec.LatestScore = h.RiskScore;
                    rec.LatestFindingCount = h.Findings.Count;
                    if (int.TryParse(h.RiskScore, out var score))
                    {
                        rec.ScoreTrend.Add(score);
                        if (rec.ScoreTrend.Count > 12) rec.ScoreTrend.RemoveAt(0);
                    }
                }
            }

            return map.Values
                .OrderByDescending(r => RiskRank(r.LatestRiskLevel))
                .ThenBy(r => r.IpAddress)
                .ToList();
        }

        private static int RiskRank(string lvl) => lvl switch
        {
            "Critical" => 4,
            "High" => 3,
            "Medium" => 2,
            "Low" => 1,
            _ => 0
        };
    }
}
