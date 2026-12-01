using System;
using System.IO;
using System.Linq;
using iTextSharp.text;
using iTextSharp.text.pdf;
using NetSecurityScanner.Core.Models;
using NetSecurityScanner.Core.Services;

namespace NetSecurityScanner.Services
{
    /// <summary>
    /// 摄像头安全扫描专业报告生成器：PDF（iTextSharp）。
    /// 报告结构：封面 → 风险摘要 → 资产信息 → 漏洞明细（CVE + 等保 + 证据）→ 整改优先级 → 附录。
    /// Word 版见 CameraWordReportGenerator。
    /// </summary>
    public class CameraReportGenerator
    {
        private readonly MlpsMappingService _mlps = new();
        private readonly CameraCveEnricher _cve = new();

        // iTextSharp 5.x 在 .NET Core 下创建中文字体时会调用 Encoding.GetEncoding("windows-1252")，
        // 而 .NET Core 默认不包含代码页编码，未注册会抛 "windows-1252 is not a supported encoding name"。
        // 静态构造中注册 CodePagesEncodingProvider 以修复中文 PDF 生成。
        static CameraReportGenerator()
        {
            try { System.Text.Encoding.RegisterProvider(System.Text.CodePagesEncodingProvider.Instance); } catch { }
        }

        // ============ 单机 PDF ============
        public void GeneratePdf(CameraScanResult r, string filePath)
        {
            BaseFont baseFont = GetChineseFont();
            var titleFont = new iTextSharp.text.Font(baseFont, 22, iTextSharp.text.Font.BOLD);
            var h1 = new iTextSharp.text.Font(baseFont, 15, iTextSharp.text.Font.BOLD);
            var h2 = new iTextSharp.text.Font(baseFont, 12, iTextSharp.text.Font.BOLD);
            var normal = new iTextSharp.text.Font(baseFont, 10);
            var small = new iTextSharp.text.Font(baseFont, 9);
            var gray = new iTextSharp.text.Font(baseFont, 9, iTextSharp.text.Font.NORMAL, new BaseColor(0x7F, 0x8C, 0x8D));

            using var fs = new FileStream(filePath, FileMode.Create);
            var doc = new Document(PageSize.A4, 40, 40, 50, 50);
            PdfWriter.GetInstance(doc, fs);
            doc.Open();

            // 封面
            doc.Add(new Paragraph(" ", normal));
            doc.Add(new Paragraph("摄像头安全扫描报告", titleFont) { Alignment = Element.ALIGN_CENTER, SpacingAfter = 8 });
            doc.Add(new Paragraph("Camera Security Assessment Report", gray) { Alignment = Element.ALIGN_CENTER, SpacingAfter = 24 });

            doc.Add(new Paragraph($"目标: {r.Target.IpAddress}", h2));
            doc.Add(new Paragraph($"扫描时间: {r.ScanTime:yyyy-MM-dd HH:mm:ss}", normal));
            doc.Add(new Paragraph($"总体风险: {r.OverallRiskLevel}    风险评分: {r.RiskScore}/100", normal));
            doc.Add(new Paragraph($"由 NetSecurityScanner 生成 · {DateTime.Now:yyyy-MM-dd HH:mm}", gray));
            doc.NewPage();

            // 风险摘要
            doc.Add(new Paragraph("一、风险摘要", h1));
            doc.Add(new Paragraph($"本报告中目标 {r.Target.IpAddress} 共发现 {r.Findings.Count} 个安全风险：", normal));
            doc.Add(new Paragraph($"  Critical(严重): {r.CriticalCount}    High(高危): {r.HighRiskCount}    Medium(中危): {r.MediumRiskCount}    Low(低危): {r.LowRiskCount}", normal));
            var (p0, p1, p2) = _mlps.Summarize(r.Findings);
            doc.Add(new Paragraph($"  整改优先级: P0(紧急) {p0}    P1(高) {p1}    P2(中/低) {p2}", normal));
            doc.Add(new Paragraph($"  综合风险评分: {r.RiskScore}/100（100 为最安全）", normal));
            doc.Add(new Paragraph(" ", normal));

            // 资产信息
            doc.Add(new Paragraph("二、资产信息", h1));
            AddKv(doc, normal, "IP 地址", r.Target.IpAddress);
            AddKv(doc, normal, "品牌", r.Target.DetectedVendor);
            AddKv(doc, normal, "固件版本", r.Target.FirmwareVersion);
            AddKv(doc, normal, "硬件型号", r.Target.HardwareVersion);
            AddKv(doc, normal, "开放端口", string.Join(", ", r.Target.OpenPorts));
            AddKv(doc, normal, "HTTP Server", r.Target.HttpServerHeader);
            AddKv(doc, normal, "可达性", r.Target.IsReachable ? "可达" : "不可达");
            doc.Add(new Paragraph(" ", normal));

            // 漏洞明细
            doc.Add(new Paragraph("三、漏洞明细", h1));
            if (!r.Findings.Any())
            {
                doc.Add(new Paragraph("未发现漏洞。", normal));
            }
            else
            {
                int idx = 1;
                foreach (var f in r.Findings.OrderByDescending(x => x.CvssScore))
                {
                    var rec = _mlps.Map(f);
                    var enrichment = _cve.Enrich(f);

                    doc.Add(new Paragraph($"{idx}. [{f.Severity}] {f.Name}", h2));
                    AddKv(doc, normal, "CVE", string.IsNullOrEmpty(f.CveId) ? "—" : f.CveId);
                    AddKv(doc, normal, "CVSS", f.CvssScore.ToString("F1"));
                    AddKv(doc, normal, "检测方式", f.DetectionMethod);
                    AddKv(doc, normal, "整改优先级", $"{rec.Priority}（{rec.PriorityLabel}）");
                    if (enrichment.Matched)
                        AddKv(doc, normal, "漏洞库", $"已收录（{enrichment.Source}）{(string.IsNullOrEmpty(enrichment.CnnvdId) ? "" : " CNNVD:" + enrichment.CnnvdId)}");
                    else
                        AddKv(doc, normal, "漏洞库", "未收录");
                    if (!string.IsNullOrEmpty(f.Description))
                        doc.Add(new Paragraph("描述: " + f.Description, normal));
                    if (!string.IsNullOrEmpty(f.Evidence))
                        doc.Add(new Paragraph("证据: " + f.Evidence, small));
                    doc.Add(new Paragraph("等保2.0: " + string.Join("；", rec.Controls.Select(c => $"{c.Category}（{c.Clause}）")), small));
                    if (!string.IsNullOrEmpty(f.Remedy))
                        doc.Add(new Paragraph("修复建议: " + f.Remedy, normal));
                    doc.Add(new Paragraph(" ", small));
                    idx++;
                }
            }

            // 整改优先级
            doc.Add(new Paragraph("四、整改优先级建议", h1));
            doc.Add(new Paragraph("P0（紧急）：可被直接利用取得控制权的问题（弱口令、远程代码执行、未授权访问），应立即处置。", normal));
            doc.Add(new Paragraph("P1（高）：高危漏洞，建议在短期窗口内修复。", normal));
            doc.Add(new Paragraph("P2（中/低）：中低风险问题，纳入常规整改计划。", normal));
            doc.Add(new Paragraph(" ", normal));

            // 附录
            doc.Add(new Paragraph("五、附录", h1));
            doc.Add(new Paragraph("等保映射依据 GB/T 22239-2019 信息安全技术 网络安全等级保护基本要求（安全通用要求主要控制点），具体条款以测评标准原文为准。", small));
            doc.Add(new Paragraph("本报告由工具自动生成，漏洞证据在生成时已做口令脱敏处理。请结合资产实际部署情况复核后使用。", gray));

            doc.Close();
        }

        private static void AddKv(Document doc, iTextSharp.text.Font font, string key, string val)
        {
            doc.Add(new Paragraph($"{key}: {(string.IsNullOrEmpty(val) ? "—" : val)}", font));
        }

        // ============ 批量 PDF ============
        public void GenerateBatchPdf(CameraBatchResult b, string filePath)
        {
            BaseFont baseFont = GetChineseFont();
            var titleFont = new iTextSharp.text.Font(baseFont, 20, iTextSharp.text.Font.BOLD);
            var h1 = new iTextSharp.text.Font(baseFont, 14, iTextSharp.text.Font.BOLD);
            var normal = new iTextSharp.text.Font(baseFont, 10);
            var gray = new iTextSharp.text.Font(baseFont, 9, iTextSharp.text.Font.NORMAL, new BaseColor(0x7F, 0x8C, 0x8D));

            using var fs = new FileStream(filePath, FileMode.Create);
            var doc = new Document(PageSize.A4, 40, 40, 50, 50);
            PdfWriter.GetInstance(doc, fs);
            doc.Open();

            doc.Add(new Paragraph("摄像头批量扫描汇总报告", titleFont) { Alignment = Element.ALIGN_CENTER, SpacingAfter = 8 });
            doc.Add(new Paragraph($"生成时间: {DateTime.Now:yyyy-MM-dd HH:mm}    耗时: {(int)b.Duration.TotalSeconds}s", gray) { Alignment = Element.ALIGN_CENTER, SpacingAfter = 20 });

            doc.Add(new Paragraph("一、总体概况", h1));
            doc.Add(new Paragraph($"目标 {b.Total} · 在线 {b.OnlineCount} · 有风险 {b.HostsWithFindings} · 漏洞总数 {b.TotalFindings}（严重 {b.CriticalFindings} / 高危 {b.HighFindings}）", normal));
            doc.Add(new Paragraph(" ", normal));

            doc.Add(new Paragraph("二、资产清单", h1));
            var table = new PdfPTable(6) { WidthPercentage = 100 };
            string[] heads = { "IP 地址", "风险", "品牌", "漏洞数", "Critical", "可达" };
            foreach (var hd in heads)
                table.AddCell(new PdfPCell(new Phrase(hd, normal)) { BackgroundColor = new BaseColor(0x34, 0x49, 0x5E), MinimumHeight = 20 });
            foreach (var h in b.Ordered())
            {
                table.AddCell(new Phrase(h.IpAddress, normal));
                table.AddCell(new Phrase(h.OverallRiskLevel, normal));
                table.AddCell(new Phrase(h.Vendor ?? "", normal));
                table.AddCell(new Phrase(h.FindingCount.ToString(), normal));
                table.AddCell(new Phrase((h.Result?.CriticalCount ?? 0).ToString(), normal));
                table.AddCell(new Phrase(h.IsReachable ? "是" : "否", normal));
            }
            doc.Add(table);

            doc.Add(new Paragraph(" ", normal));
            doc.Add(new Paragraph("三、说明", h1));
            doc.Add(new Paragraph("本报告为批量扫描汇总，单机详情请使用单目标报告导出。证据已做口令脱敏处理。", gray));
            doc.Close();
        }

        // ============ 辅助 ============
        private static BaseFont GetChineseFont()
        {
            // 逐个尝试中文字体（.ttc 需带 face 索引 ",0"），任一成功即用；失败则继续下一个
            foreach (var candidate in new[]
            {
                @"C:\Windows\Fonts\msyh.ttc,0",
                @"C:\Windows\Fonts\simhei.ttf,0",
                @"C:\Windows\Fonts\simsun.ttc,0",
                @"C:\Windows\Fonts\mingliu.ttc,0"
            })
            {
                var path = candidate.Substring(0, candidate.LastIndexOf(','));
                if (!File.Exists(path)) continue;
                try { return BaseFont.CreateFont(candidate, BaseFont.IDENTITY_H, BaseFont.EMBEDDED); }
                catch { }
            }
            // 最终回退：单参数 HELVETICA，不触及代码页编码（避免 .NET Core 编码缺失崩溃）
            return BaseFont.CreateFont(BaseFont.HELVETICA, BaseFont.WINANSI, false);
        }
    }
}
