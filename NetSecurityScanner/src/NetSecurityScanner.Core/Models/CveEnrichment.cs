using System;
using System.Collections.Generic;

namespace NetSecurityScanner.Core.Models
{
    /// <summary>
    /// CVE 库联动补全信息。
    /// </summary>
    public class CveEnrichment
    {
        /// <summary>是否在本地漏洞库中命中。</summary>
        public bool Matched { get; set; }
        public string CveId { get; set; } = "";
        public string CnnvdId { get; set; } = "";
        public string CnvdId { get; set; } = "";
        public string Title { get; set; } = "";
        public string Description { get; set; } = "";
        public string VulnType { get; set; } = "";
        public string Severity { get; set; } = "";
        public double CvssScore { get; set; }
        public string Solution { get; set; } = "";
        public string ReferenceUrl { get; set; } = "";
        public string PatchUrl { get; set; } = "";
        public string Source { get; set; } = "";
        public List<string> Tags { get; set; } = new();
    }

    /// <summary>
    /// 等保2.0（GB/T 22239-2019）控制项映射。
    /// </summary>
    public class MlpsControl
    {
        /// <summary>控制项类别，如「身份鉴别」「访问控制」「入侵防范」。</summary>
        public string Category { get; set; } = "";
        /// <summary>控制项描述。</summary>
        public string Description { get; set; } = "";
        /// <summary>对应等保条款参考编号（如 8.1.4.1）。</summary>
        public string Clause { get; set; } = "";
    }

    /// <summary>
    /// 等保整改建议（含优先级）。
    /// </summary>
    public class MlpsRecommendation
    {
        public string Priority { get; set; } = "P2";   // P0/P1/P2
        public string PriorityLabel { get; set; } = "中";
        public List<MlpsControl> Controls { get; set; } = new();
        public string Summary { get; set; } = "";
    }
}
