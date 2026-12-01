using System;
using System.Collections.Generic;
using System.Linq;
using NetSecurityScanner.Core.Models;

namespace NetSecurityScanner.Core.Services
{
    /// <summary>
    /// 等保2.0（GB/T 22239-2019）映射服务。
    /// 依据漏洞类型/检测方式/名称，将摄像头漏洞映射到安全通用要求的控制项类别，
    /// 并给出 P0/P1/P2 整改优先级。
    /// 说明：条款参考编号仅为类别示例，具体条款以测评标准原文为准。
    /// </summary>
    public class MlpsMappingService
    {
        // 控制项类别定义（对应 GB/T 22239-2019 安全通用要求主要控制点）
        private static readonly Dictionary<string, (string desc, string clause)> ControlCatalog = new()
        {
            ["身份鉴别"] = ("应对登录用户进行身份标识和鉴别，采用口令复杂度与登录失败处理", "安全计算环境-身份鉴别"),
            ["访问控制"] = ("应授予管理用户所需最小权限，并对重要主体客体设置访问控制策略", "安全计算环境-访问控制"),
            ["入侵防范"] = ("应能发现可能存在的已知漏洞并及时修补，遵循最小安装原则", "安全计算环境-入侵防范"),
            ["恶意代码防范"] = ("应安装防恶意代码软件或采取等效措施并定期更新", "安全计算环境-恶意代码防范"),
            ["数据保密性"] = ("应对重要业务数据传输与存储采用加密等保护措施", "安全计算环境-数据保密性"),
            ["数据完整性"] = ("应对重要业务数据在传输过程中校验完整性", "安全计算环境-数据完整性"),
            ["通信传输"] = ("应采用校验技术或密码技术保证通信过程中数据完整性", "安全通信网络-通信传输"),
            ["区域边界"] = ("应在网络边界设置访问控制策略，限制非授权访问", "安全区域边界-访问控制"),
            ["安全审计"] = ("应对重要用户行为和重要安全事件进行审计", "安全计算环境-安全审计"),
        };

        /// <summary>
        /// 为一条摄像头漏洞生成等保映射与整改优先级。
        /// </summary>
        public MlpsRecommendation Map(CameraVulnFinding finding)
        {
            var categories = InferCategories(finding);
            var rec = new MlpsRecommendation();

            foreach (var cat in categories.Distinct())
            {
                if (ControlCatalog.TryGetValue(cat, out var info))
                {
                    rec.Controls.Add(new MlpsControl
                    {
                        Category = cat,
                        Description = info.desc,
                        Clause = info.clause
                    });
                }
            }

            (rec.Priority, rec.PriorityLabel) = PriorityOf(finding);
            rec.Summary = BuildSummary(finding, rec.Controls);
            return rec;
        }

        private static IEnumerable<string> InferCategories(CameraVulnFinding f)
        {
            var text = $"{f.Name} {f.DetectionMethod} {f.CveId}".ToLowerInvariant();

            // 弱口令 / 认证 → 身份鉴别 + 访问控制
            if (text.Contains("弱口令") || text.Contains("密码") || text.Contains("认证") ||
                text.Contains("登录") || text.Contains("credential"))
            {
                yield return "身份鉴别";
                yield return "访问控制";
            }

            // 未授权访问 / RTSP 匿名 → 访问控制
            if (text.Contains("未授权") || text.Contains("匿名") || text.Contains("无认证"))
                yield return "访问控制";

            // 远程代码执行 / 命令注入 / PoC 漏洞 → 入侵防范 + 恶意代码防范
            if (text.Contains("rce") || text.Contains("远程") || text.Contains("注入") ||
                text.Contains("执行") || text.Contains("poc") || text.Contains("cve") ||
                text.Contains("越权") || text.Contains("后门"))
            {
                yield return "入侵防范";
                yield return "恶意代码防范";
            }

            // 明文传输 / HTTP 未加密 / Telnet / FTP → 通信传输 / 数据保密性
            if (text.Contains("http") || text.Contains("明文") || text.Contains("telnet") ||
                text.Contains("ftp") || text.Contains("未加密") || text.Contains("tls"))
            {
                yield return "通信传输";
                yield return "数据保密性";
            }

            // 信息泄露 / 敏感信息 → 数据保密性
            if (text.Contains("泄露") || text.Contains("敏感") || text.Contains("信息"))
                yield return "数据保密性";

            // 兜底
            if (!yield_has_any(f))
                yield return "入侵防范";
        }

        // 辅助：判断上面是否有任意匹配（避免空类别）
        private static bool yield_has_any(CameraVulnFinding f)
        {
            var text = $"{f.Name} {f.DetectionMethod} {f.CveId}".ToLowerInvariant();
            return text.Contains("弱口令") || text.Contains("密码") || text.Contains("认证") || text.Contains("登录") ||
                   text.Contains("credential") || text.Contains("未授权") || text.Contains("匿名") || text.Contains("无认证") ||
                   text.Contains("rce") || text.Contains("远程") || text.Contains("注入") || text.Contains("执行") ||
                   text.Contains("poc") || text.Contains("cve") || text.Contains("越权") || text.Contains("后门") ||
                   text.Contains("http") || text.Contains("明文") || text.Contains("telnet") || text.Contains("ftp") ||
                   text.Contains("未加密") || text.Contains("tls") || text.Contains("泄露") || text.Contains("敏感");
        }

        private static (string priority, string label) PriorityOf(CameraVulnFinding f)
        {
            // P0：可被直接利用拿到控制权（弱口令、RCE、未授权访问）
            if (f.Severity == "Critical") return ("P0", "紧急");
            var text = $"{f.Name} {f.CveId}".ToLowerInvariant();
            if (text.Contains("弱口令") || text.Contains("rce") || text.Contains("远程") ||
                text.Contains("未授权") || text.Contains("注入"))
                return ("P0", "紧急");

            if (f.Severity == "High" || f.CvssScore >= 7.0) return ("P1", "高");
            if (f.Severity == "Medium" || f.CvssScore >= 4.0) return ("P2", "中");
            return ("P2", "低");
        }

        private static string BuildSummary(CameraVulnFinding f, List<MlpsControl> controls)
        {
            if (controls.Count == 0)
                return "建议结合资产实际部署情况评估整改。";
            var cats = string.Join("、", controls.Select(c => c.Category).Distinct());
            return $"涉及等保2.0控制项：{cats}。建议按「{f.Remedy?.Split('\n').FirstOrDefault() ?? "升级至最新固件并加固配置"}」优先整改。";
        }

        /// <summary>
        /// 汇总一组漏洞的整改优先级分布。
        /// </summary>
        public (int p0, int p1, int p2) Summarize(IEnumerable<CameraVulnFinding> findings)
        {
            int p0 = 0, p1 = 0, p2 = 0;
            foreach (var f in findings)
            {
                var (p, _) = PriorityOf(f);
                if (p == "P0") p0++;
                else if (p == "P1") p1++;
                else p2++;
            }
            return (p0, p1, p2);
        }
    }
}
