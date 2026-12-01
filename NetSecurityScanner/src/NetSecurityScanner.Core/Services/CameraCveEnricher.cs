using System;
using System.Collections.Generic;
using System.Linq;
using NetSecurityScanner.Core.Models;
using NetSecurityScanner.Models;
using NetSecurityScanner.Services;
using CameraVulnFinding = NetSecurityScanner.Core.Models.CameraVulnFinding;

namespace NetSecurityScanner.Core.Services
{
    /// <summary>
    /// 摄像头漏洞 CVE 库联动补全器。
    /// 按 CVE 编号在本地已联网更新的漏洞库（LocalVulnerabilityLibrary）中查找，
    /// 补全 CVSS、描述、修复建议、参考链接等，标注「库内命中 / 未收录」。
    /// </summary>
    public class CameraCveEnricher
    {
        private Dictionary<string, LocalVulnerabilityEntry>? _byCve;
        private readonly object _lock = new();

        public CameraCveEnricher()
        {
            // 惰性加载：构造时不读取漏洞库（避免在 UI 线程构造窗口时同步等待大库加载，
            // 与后台联网更新写库产生竞争导致构造抛异常）。首次 Enrich 时才构建索引。
        }

        private Dictionary<string, LocalVulnerabilityEntry> GetIndex()
        {
            if (_byCve != null) return _byCve;
            lock (_lock)
            {
                if (_byCve != null) return _byCve;
                var map = new Dictionary<string, LocalVulnerabilityEntry>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    var all = LocalVulnerabilityLibrary.Instance.GetAll();
                    foreach (var e in all)
                    {
                        if (!string.IsNullOrWhiteSpace(e.CveId) && !map.ContainsKey(e.CveId))
                            map[e.CveId] = e;
                    }
                }
                catch
                {
                    // 库不可用时保持空，后续按未收录处理
                }
                _byCve = map;
                return _byCve;
            }
        }

        /// <summary>本地库收录条数（触发一次索引构建）。</summary>
        public int LibraryCount => GetIndex().Count;

        /// <summary>
        /// 对单条漏洞做 CVE 补全。
        /// </summary>
        public CveEnrichment Enrich(CameraVulnFinding finding)
        {
            var result = new CveEnrichment
            {
                CveId = finding.CveId ?? "",
                Title = finding.Name ?? "",
                Description = finding.Description ?? "",
                Severity = finding.Severity ?? "",
                CvssScore = finding.CvssScore,
                Solution = finding.Remedy ?? "",
                Matched = false
            };

            if (string.IsNullOrWhiteSpace(finding.CveId) || !GetIndex().TryGetValue(finding.CveId, out var entry))
            {
                result.Source = "仅扫描引擎";
                return result;
            }

            result.Matched = true;
            result.CnnvdId = entry.CnnvdId;
            result.CnvdId = entry.CnvdId;
            result.VulnType = entry.VulnType;
            result.Source = string.IsNullOrEmpty(entry.Source) ? "本地漏洞库" : entry.Source;
            result.Tags = entry.Tags ?? new List<string>();

            // 库内更精确的字段优先补全（避免覆盖扫描器已有的有效值）
            if (!string.IsNullOrWhiteSpace(entry.Title))
                result.Title = entry.Title;
            if (!string.IsNullOrWhiteSpace(entry.Description))
                result.Description = entry.Description;
            if (!string.IsNullOrWhiteSpace(entry.Severity))
                result.Severity = entry.Severity;
            if (entry.CvssScore > 0)
                result.CvssScore = entry.CvssScore;
            if (!string.IsNullOrWhiteSpace(entry.Solution))
                result.Solution = entry.Solution;
            result.ReferenceUrl = string.IsNullOrWhiteSpace(entry.ReferenceUrl)
                ? $"https://nvd.nist.gov/vuln/detail/{entry.CveId}"
                : entry.ReferenceUrl;
            result.PatchUrl = entry.PatchUrl ?? "";

            return result;
        }

        /// <summary>
        /// 对扫描结果中的全部漏洞做补全，返回 CVE→补全 映射。
        /// </summary>
        public Dictionary<string, CveEnrichment> EnrichAll(IEnumerable<CameraVulnFinding> findings)
        {
            var map = new Dictionary<string, CveEnrichment>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in findings)
            {
                if (string.IsNullOrWhiteSpace(f.CveId)) continue;
                if (map.ContainsKey(f.CveId)) continue;
                map[f.CveId] = Enrich(f);
            }
            return map;
        }
    }
}
