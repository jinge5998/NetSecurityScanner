using System;
using System.IO;
using System.Linq;
using Xceed.Document.NET;
using Xceed.Words.NET;
using NetSecurityScanner.Core.Models;
using NetSecurityScanner.Core.Services;

namespace NetSecurityScanner.Services
{
    /// <summary>
    /// 摄像头安全扫描 Word 报告生成器（DocX）。
    /// PDF 版见 CameraReportGenerator。
    /// </summary>
    public class CameraWordReportGenerator
    {
        private readonly MlpsMappingService _mlps = new();

        public void GenerateWord(CameraScanResult r, string filePath)
        {
            if (File.Exists(filePath)) File.Delete(filePath);
            using var doc = DocX.Create(filePath);

            doc.InsertParagraph("摄像头安全扫描报告").FontSize(22).Bold().Alignment = Alignment.center;
            doc.InsertParagraph("Camera Security Assessment Report").FontSize(10).Color(Xceed.Drawing.Color.Gray).Alignment = Alignment.center;
            doc.InsertParagraph($"目标: {r.Target.IpAddress}    扫描时间: {r.ScanTime:yyyy-MM-dd HH:mm:ss}").FontSize(11);
            doc.InsertParagraph($"总体风险: {r.OverallRiskLevel}    风险评分: {r.RiskScore}/100").FontSize(11);
            doc.InsertParagraph($"由 NetSecurityScanner 生成 · {DateTime.Now:yyyy-MM-dd HH:mm}").FontSize(9).Color(Xceed.Drawing.Color.Gray);
            doc.InsertParagraph();

            doc.InsertParagraph("一、风险摘要").FontSize(15).Bold();
            doc.InsertParagraph($"共发现 {r.Findings.Count} 个安全风险：Critical {r.CriticalCount} · High {r.HighRiskCount} · Medium {r.MediumRiskCount} · Low {r.LowRiskCount}").FontSize(11);
            var (p0, p1, p2) = _mlps.Summarize(r.Findings);
            doc.InsertParagraph($"整改优先级：P0(紧急) {p0} · P1(高) {p1} · P2(中/低) {p2}").FontSize(11);
            doc.InsertParagraph();

            doc.InsertParagraph("二、资产信息").FontSize(15).Bold();
            void Kv(string k, string v) => doc.InsertParagraph($"{k}: {(string.IsNullOrEmpty(v) ? "—" : v)}").FontSize(11);
            Kv("IP 地址", r.Target.IpAddress);
            Kv("品牌", r.Target.DetectedVendor);
            Kv("固件版本", r.Target.FirmwareVersion);
            Kv("开放端口", string.Join(", ", r.Target.OpenPorts));
            Kv("HTTP Server", r.Target.HttpServerHeader);
            Kv("可达性", r.Target.IsReachable ? "可达" : "不可达");
            doc.InsertParagraph();

            doc.InsertParagraph("三、漏洞明细").FontSize(15).Bold();
            if (!r.Findings.Any())
            {
                doc.InsertParagraph("未发现漏洞。").FontSize(11);
            }
            else
            {
                var table = doc.AddTable(r.Findings.Count + 1, 6);
                table.Design = TableDesign.TableGrid;
                string[] heads = { "严重度", "漏洞名称", "CVE", "CVSS", "优先级", "检测方式" };
                for (int c = 0; c < heads.Length; c++)
                    table.Rows[0].Cells[c].Paragraphs[0].Append(heads[c]).Bold().FontSize(9);

                int row = 1;
                foreach (var f in r.Findings.OrderByDescending(x => x.CvssScore))
                {
                    var rec = _mlps.Map(f);
                    table.Rows[row].Cells[0].Paragraphs[0].Append(f.Severity ?? "").FontSize(9);
                    table.Rows[row].Cells[1].Paragraphs[0].Append(f.Name ?? "").FontSize(9);
                    table.Rows[row].Cells[2].Paragraphs[0].Append(f.CveId ?? "").FontSize(9);
                    table.Rows[row].Cells[3].Paragraphs[0].Append(f.CvssScore.ToString("F1")).FontSize(9);
                    table.Rows[row].Cells[4].Paragraphs[0].Append(rec.Priority).FontSize(9);
                    table.Rows[row].Cells[5].Paragraphs[0].Append(f.DetectionMethod ?? "").FontSize(9);
                    row++;
                }
                doc.InsertTable(table);

                doc.InsertParagraph("详情与整改建议").FontSize(13).Bold();
                int idx = 1;
                foreach (var f in r.Findings.OrderByDescending(x => x.CvssScore))
                {
                    var rec = _mlps.Map(f);
                    doc.InsertParagraph($"{idx}. [{f.Severity}] {f.Name}（{f.CveId}）").FontSize(11).Bold();
                    if (!string.IsNullOrEmpty(f.Evidence))
                        doc.InsertParagraph("证据: " + f.Evidence).FontSize(9);
                    doc.InsertParagraph("等保2.0: " + string.Join("；", rec.Controls.Select(c => $"{c.Category}（{c.Clause}）"))).FontSize(9);
                    if (!string.IsNullOrEmpty(f.Remedy))
                        doc.InsertParagraph("修复建议: " + f.Remedy).FontSize(10);
                    idx++;
                }
            }
            doc.InsertParagraph();

            doc.InsertParagraph("四、整改优先级建议").FontSize(15).Bold();
            doc.InsertParagraph("P0（紧急）：弱口令、远程代码执行、未授权访问等可被直接利用的问题，应立即处置。").FontSize(10);
            doc.InsertParagraph("P1（高）：高危漏洞，建议短期窗口内修复。").FontSize(10);
            doc.InsertParagraph("P2（中/低）：纳入常规整改计划。").FontSize(10);
            doc.InsertParagraph();

            doc.InsertParagraph("五、附录").FontSize(15).Bold();
            doc.InsertParagraph("等保映射依据 GB/T 22239-2019 安全通用要求主要控制点，具体条款以测评标准原文为准。").FontSize(9).Color(Xceed.Drawing.Color.Gray);
            doc.InsertParagraph("本报告由工具自动生成，证据已做口令脱敏处理，请结合资产实际情况复核后使用。").FontSize(9).Color(Xceed.Drawing.Color.Gray);

            doc.Save();
        }
    }
}
