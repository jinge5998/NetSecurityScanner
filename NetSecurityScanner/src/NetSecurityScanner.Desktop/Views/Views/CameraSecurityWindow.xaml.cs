using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using NetSecurityScanner.Core.Models;
using NetSecurityScanner.Core.Services;
using NetSecurityScanner.Services;

namespace NetSecurityScanner.Views
{
    public partial class CameraSecurityWindow : Window
    {
        private CancellationTokenSource? _cts;
        private CameraScanResult? _lastResult;
        private CameraBatchResult? _lastBatch;
        private ICollectionView? _findingsView;
        private readonly ObservableCollection<CameraFindingRow> _findings = new();
        private readonly ObservableCollection<LiveItem> _live = new();
        private readonly ObservableCollection<StageChipModel> _stages = new();
        private readonly ObservableCollection<CameraHostResult> _assets = new();
        private readonly CameraScanHistoryService _history = new();
        private readonly CameraCveEnricher _cveEnricher = new();
        private readonly MlpsMappingService _mlps = new();
        private readonly Dictionary<string, CveEnrichment> _cveCache = new(StringComparer.OrdinalIgnoreCase);
        private readonly ObservableCollection<CameraSessionIndexItem> _historyItems = new();
        private readonly ObservableCollection<LedgerRow> _ledger = new();
        private DispatcherTimer? _elapsedTimer;
        private DateTime _scanStart;
        private int _currentStage = -1;

        private static readonly string[] StageNames = { "端口探测", "ONVIF", "指纹识别", "固件探测", "PoC 检测", "RTSP 认证", "弱口令" };

        public ObservableCollection<StageChipModel> Stages => _stages;

        public CameraSecurityWindow()
        {
            InitializeComponent();
            DataContext = this;
            InitStages();
            ListFindings.ItemsSource = _live;
            _findingsView = CollectionViewSource.GetDefaultView(_findings);
            _findingsView.Filter = FilterFinding;
            DgFindings.ItemsSource = _findingsView;
            DgAssets.ItemsSource = _assets;
            DgLedger.ItemsSource = _ledger;
            DgHistory.ItemsSource = _historyItems;
            DgHistory.SelectionChanged += (_, _) => UpdateCompareState();
            DrawGauge(null, "待扫描");
            TxtTargetIp.TextChanged += (_, _) => UpdateTargetCount();
            Loaded += (_, _) =>
            {
                LoadSavedOptions();
                RefreshHistory();
                RefreshLedger();
            };
            Closed += (_, _) => SaveOptions();
        }

        // ---------------- 资产台账视图切换 ----------------
        private void BtnViewBatch_Click(object sender, RoutedEventArgs e) => SwitchAssetView(showLedger: false);
        private void BtnViewLedger_Click(object sender, RoutedEventArgs e) => SwitchAssetView(showLedger: true);

        private void SwitchAssetView(bool showLedger)
        {
            DgAssets.Visibility = showLedger ? Visibility.Collapsed : Visibility.Visible;
            DgLedger.Visibility = showLedger ? Visibility.Visible : Visibility.Collapsed;
            BtnViewBatch.Style = (Style)FindResource(showLedger ? "GhostButton" : "PrimaryButton");
            BtnViewLedger.Style = (Style)FindResource(showLedger ? "PrimaryButton" : "GhostButton");
            LblBatchSummary.Text = showLedger ? "跨会话资产台账（按 IP 归并）" : _batchSummaryText;
            if (showLedger) RefreshLedger();
        }

        private void RefreshLedger()
        {
            // 资产台账需读取多份历史会话文件，放到后台线程构建，避免 UI 卡顿。
            _ = Task.Run(() =>
            {
                List<CameraAssetRecord> records;
                try { records = _history.BuildAssetLedger(); }
                catch { return; }
                Dispatcher.Invoke(() =>
                {
                    _ledger.Clear();
                    foreach (var a in records)
                        _ledger.Add(new LedgerRow(a));
                });
            });
        }

        // ---------------- 扫描配置持久化 ----------------
        private static string OptionsFile => System.IO.Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NetSecurityScanner", "camera_scan_options.json");

        private void LoadSavedOptions()
        {
            try
            {
                if (!System.IO.File.Exists(OptionsFile)) return;
                var json = System.IO.File.ReadAllText(OptionsFile);
                var opt = System.Text.Json.JsonSerializer.Deserialize<SavedOptions>(json);
                if (opt == null) return;
                if (!string.IsNullOrWhiteSpace(opt.TargetIp)) TxtTargetIp.Text = opt.TargetIp;
                SelectComboByTag(CmbVendor, opt.VendorTag);
                SelectComboByTag(CmbScanMode, opt.ScanModeTag);
                ChkWeakPassword.IsChecked = false; // 授权开关不持久化，始终默认关闭
            }
            catch { }
        }

        private void SaveOptions()
        {
            try
            {
                var opt = new SavedOptions
                {
                    TargetIp = TxtTargetIp.Text,
                    VendorTag = (CmbVendor.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "",
                    ScanModeTag = (CmbScanMode.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "Full"
                };
                var dir = System.IO.Path.GetDirectoryName(OptionsFile);
                if (!string.IsNullOrEmpty(dir) && !System.IO.Directory.Exists(dir))
                    System.IO.Directory.CreateDirectory(dir);
                var json = System.Text.Json.JsonSerializer.Serialize(opt, new System.Text.Json.JsonSerializerOptions { WriteIndented = true });
                System.IO.File.WriteAllText(OptionsFile, json);
            }
            catch { }
        }

        private static void SelectComboByTag(ComboBox combo, string? tag)
        {
            if (combo == null || tag == null) return;
            foreach (var item in combo.Items)
            {
                if (item is ComboBoxItem ci && (ci.Tag?.ToString() ?? "") == tag)
                {
                    combo.SelectedItem = ci;
                    return;
                }
            }
        }

        // ---------------- 阶段 Stepper ----------------
        private void InitStages()
        {
            _stages.Clear();
            for (int i = 0; i < StageNames.Length; i++)
                _stages.Add(new StageChipModel { Name = StageNames[i] });
            SetStageVisuals();
        }

        private void SetStageVisuals()
        {
            for (int i = 0; i < _stages.Count; i++)
            {
                var s = _stages[i];
                if (s.State == StageState.Done) { s.Bg = "#DCFCE7"; s.Fg = "#16A34A"; s.Glyph = "✓"; }
                else if (s.State == StageState.Active) { s.Bg = "#DBEAFE"; s.Fg = "#2563EB"; s.Glyph = "●"; }
                else if (s.State == StageState.Skipped) { s.Bg = "#E5E7EB"; s.Fg = "#6B7280"; s.Glyph = "–"; }
                else if (s.State == StageState.Failed) { s.Bg = "#FEE2E2"; s.Fg = "#DC2626"; s.Glyph = "✕"; }
                else { s.Bg = "#F3F4F6"; s.Fg = "#9CA3AF"; s.Glyph = "○"; }
            }
        }

        private void MarkStage(int index, bool skipped = false)
        {
            for (int i = 0; i < index && i < _stages.Count; i++)
                if (_stages[i].State == StageState.Pending || _stages[i].State == StageState.Active)
                    _stages[i].State = StageState.Done;
            if (index >= 0 && index < _stages.Count)
                _stages[index].State = skipped ? StageState.Skipped : StageState.Active;
            _currentStage = index;
            SetStageVisuals();
            LblStage.Text = index >= 0 && index < StageNames.Length ? StageNames[index] : "就绪";
        }

        private void MarkAllStagesDone()
        {
            foreach (var s in _stages)
                if (s.State == StageState.Active || s.State == StageState.Pending)
                    s.State = StageState.Done;
            SetStageVisuals();
            LblStage.Text = "扫描完成";
        }

        // ---------------- 日志 / 实时发现 ----------------
        private static readonly Regex StageRegex = new(@"阶段\s*(\d)\s*/\s*7", RegexOptions.Compiled);

        private void AppendLog(string msg)
        {
            Dispatcher.Invoke(() =>
            {
                TxtLog.AppendText($"[{DateTime.Now:HH:mm:ss}] {msg}\n");
                TxtLog.ScrollToEnd();

                var m = StageRegex.Match(msg);
                if (m.Success && int.TryParse(m.Groups[1].Value, out var n))
                {
                    bool skipped = msg.Contains("已跳过");
                    MarkStage(n - 1, skipped);
                }
                if (msg.Contains("扫描完成")) MarkAllStagesDone();
            });
        }

        private void AppendLive(string msg)
        {
            string sev = "Info";
            if (msg.Contains("弱口令")) sev = "Critical";
            else if (msg.Contains("未授权") || msg.Contains("确认漏洞") || msg.Contains("[!]")) sev = "High";
            Dispatcher.Invoke(() =>
            {
                _live.Add(new LiveItem { Text = msg, Severity = sev });
                if (_live.Count > 500) _live.RemoveAt(0);
                ListFindings.ScrollIntoView(_live[_live.Count - 1]);
            });
        }

        // ---------------- 扫描控制 ----------------
        private void UpdateTargetCount()
        {
            var parsed = CameraTargetParser.Parse(TxtTargetIp.Text, CameraTargetParser.DefaultMaxTargets);
            LblTargetCount.Text = parsed.Targets.Count > 1 ? $"共 {parsed.Targets.Count} 个目标" : "";
        }

        private void BtnStart_Click(object sender, RoutedEventArgs e)
        {
            var raw = TxtTargetIp.Text?.Trim() ?? "";
            if (string.IsNullOrWhiteSpace(raw))
            {
                MessageBox.Show("请输入目标 IP 地址", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var parsed = CameraTargetParser.Parse(raw, CameraTargetParser.DefaultMaxTargets);
            if (parsed.Targets.Count == 0)
            {
                MessageBox.Show("未能解析出有效目标。支持单 IP、CIDR（192.168.1.0/24）、区间（192.168.1.10-50）。",
                    "目标无效", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            bool isBatch = parsed.Targets.Count > 1;
            if (isBatch)
            {
                var msg = $"将批量扫描 {parsed.Targets.Count} 个目标，主机并发数 4。\n";
                if (parsed.HasPublicAddress)
                    msg += "\n⚠ 输入包含公网地址：仅可对已获授权的资产进行扫描。\n";
                if (parsed.Warnings.Count > 0)
                    msg += "\n" + string.Join("\n", parsed.Warnings);
                msg += "\n是否继续？";
                if (MessageBox.Show(msg, "批量扫描确认", MessageBoxButton.OKCancel, MessageBoxImage.Warning) != MessageBoxResult.OK)
                    return;
            }

            TxtLog.Clear();
            _live.Clear();
            _findings.Clear();
            _assets.Clear();
            _lastResult = null;
            _lastBatch = null;
            InitStages();
            ResetUI();
            _batchSummaryText = "尚未执行批量扫描";
            LblBatchSummary.Text = _batchSummaryText;
            BtnBatchExport.IsEnabled = false;

            _cts?.Dispose();
            _cts = new CancellationTokenSource();
            BtnStart.IsEnabled = false;
            BtnStop.Visibility = Visibility.Visible;
            BtnExport.IsEnabled = false;
            StatusDot.Fill = (Brush)new BrushConverter().ConvertFromString("#3B82F6")!;

            _scanStart = DateTime.Now;
            _elapsedTimer?.Stop();
            _elapsedTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _elapsedTimer.Tick += (_, _) =>
            {
                var s = (int)(DateTime.Now - _scanStart).TotalSeconds;
                LblElapsed.Text = $"耗时 {s}s";
            };
            _elapsedTimer.Start();

            if (isBatch)
                _ = RunBatchAsync(parsed.Targets, _cts.Token);
            else
                _ = RunScanAsync(parsed.Targets[0], _cts.Token);
        }

        // ---------------- 历史与对比 ----------------
        private static string DescribeOptions(CameraScanOptions o)
        {
            var parts = new List<string> { o.EnablePoCDetection ? "完整" : "快速" };
            if (!string.IsNullOrEmpty(o.ForcedVendor)) parts.Add($"品牌:{o.ForcedVendor}");
            if (o.EnableWeakPasswordScan) parts.Add("弱口令");
            return string.Join(" · ", parts);
        }

        private async Task SaveSessionSafeAsync(Func<CameraScanSession> factory)
        {
            try
            {
                var session = factory();
                await _history.SaveAsync(session);
                Dispatcher.Invoke(RefreshHistory);
            }
            catch (Exception ex)
            {
                AppendLog($"[!] 保存扫描历史失败: {ex.Message}");
            }
        }

        private void RefreshHistory()
        {
            try
            {
                _historyItems.Clear();
                foreach (var item in _history.LoadIndex())
                    _historyItems.Add(item);
                LblHistoryHint.Text = _historyItems.Count == 0
                    ? "暂无历史记录（完成一次扫描后自动保存）"
                    : $"共 {_historyItems.Count} 条记录，勾选两条后点击「对比差异」";
                UpdateCompareState();
            }
            catch { }
        }

        private void BtnRefreshHistory_Click(object sender, RoutedEventArgs e) => RefreshHistory();

        private void UpdateCompareState()
        {
            BtnCompare.IsEnabled = DgHistory.SelectedItems != null && DgHistory.SelectedItems.Count == 2;
        }

        private void BtnCompare_Click(object sender, RoutedEventArgs e)
        {
            if (DgHistory.SelectedItems == null || DgHistory.SelectedItems.Count != 2)
            {
                MessageBox.Show("请勾选两条历史记录（按住 Ctrl 多选）。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            var items = DgHistory.SelectedItems.Cast<CameraSessionIndexItem>().OrderBy(x => x.Timestamp).ToList();
            var older = _history.LoadSession(items[0]);
            var newer = _history.LoadSession(items[1]);
            if (older == null || newer == null)
            {
                MessageBox.Show("加载历史会话失败（文件可能已被清理）。", "错误", MessageBoxButton.OK, MessageBoxImage.Warning);
                RefreshHistory();
                return;
            }

            var diff = _history.DiffSessions(older, newer);

            ListDiffAdded.ItemsSource = diff.Added;
            ListDiffFixed.ItemsSource = diff.Fixed;
            ListDiffPersist.ItemsSource = diff.Persisting;
            LblDiffAdded.Text = $"新增 {diff.Added.Count}";
            LblDiffFixed.Text = $"已修复 {diff.Fixed.Count}";
            LblDiffPersist.Text = $"仍存在 {diff.Persisting.Count}";

            var trend = diff.ScoreDelta > 0 ? $"↑ +{diff.ScoreDelta}（改善）"
                      : diff.ScoreDelta < 0 ? $"↓ {diff.ScoreDelta}（恶化）"
                      : "持平";
            LblDiffTitle.Visibility = Visibility.Visible;
            LblDiffTitle.Text =
                $"差异对比：{diff.OlderTime:MM-dd HH:mm} → {diff.NewerTime:MM-dd HH:mm}    平均评分 {diff.OldScore} → {diff.NewScore}（{trend}）";
        }

        // ---------------- 批量扫描 ----------------
        private async Task RunBatchAsync(IReadOnlyList<string> targets, CancellationToken ct)
        {
            var logger = new EmptyLogger<CameraSecurityScanner>();
            var service = new CameraBatchScanService(logger);
            var options = BuildOptionsFromUi();

            var overall = new Progress<int>(p => Dispatcher.Invoke(() =>
            {
                ScanProgressBar.Value = p;
                LblProgressPercent.Text = $"{p}%";
            }));
            var hostLog = new Progress<string>(msg => AppendLog(msg));

            try
            {
                var batch = await service.ScanAsync(
                    targets, options, hostConcurrency: 4,
                    overallProgress: overall, hostProgress: hostLog,
                    onHostCompleted: hr => Dispatcher.Invoke(() => _assets.Add(hr)),
                    cancellationToken: ct);

                _lastBatch = batch;
                Dispatcher.Invoke(() => DisplayBatchSummary(batch));
                await SaveSessionSafeAsync(() => _history.CreateSession(batch, "batch", DescribeOptions(options), options.EnableWeakPasswordScan));
            }
            catch (OperationCanceledException)
            {
                AppendLog("[!] 批量扫描已取消");
                Dispatcher.Invoke(() => { StatusDot.Fill = (Brush)new BrushConverter().ConvertFromString("#94A3B8")!; LblStage.Text = "已取消"; });
            }
            catch (Exception ex)
            {
                AppendLog($"[×] 批量扫描异常: {ex.Message}");
                Dispatcher.Invoke(() => { StatusDot.Fill = (Brush)new BrushConverter().ConvertFromString("#DC2626")!; LblStage.Text = "扫描异常"; });
            }
            finally
            {
                Dispatcher.Invoke(() =>
                {
                    BtnStart.IsEnabled = true;
                    BtnStop.Visibility = Visibility.Collapsed;
                    _elapsedTimer?.Stop();
                    BtnBatchExport.IsEnabled = _lastBatch != null && _lastBatch.Hosts.Count > 0;
                    if (_lastBatch != null) MarkAllStagesDone();
                });
            }
        }

        private string _batchSummaryText = "尚未执行批量扫描";

        private void DisplayBatchSummary(CameraBatchResult batch)
        {
            _batchSummaryText =
                $"目标 {batch.Total} · 在线 {batch.OnlineCount} · 有风险 {batch.HostsWithFindings} · " +
                $"漏洞 {batch.TotalFindings}（严重 {batch.CriticalFindings} / 高危 {batch.HighFindings}）";
            LblBatchSummary.Text = _batchSummaryText;

            LblKpiReachable.Text = $"{batch.OnlineCount}/{batch.Total}";
            LblKpiTotal.Text = batch.TotalFindings.ToString();
            LblKpiCritical.Text = batch.CriticalFindings.ToString();
            LblKpiElapsed.Text = $"{(int)batch.Duration.TotalSeconds}s";
            LblElapsed.Text = $"耗时 {(int)batch.Duration.TotalSeconds}s";
            LblStage.Text = batch.Cancelled ? "批量扫描已取消" : "批量扫描完成";

            // 汇总视图风险分布
            int crit = batch.Hosts.Count(h => h.OverallRiskLevel == "Critical");
            int high = batch.Hosts.Count(h => h.OverallRiskLevel == "High");
            int med = batch.Hosts.Count(h => h.OverallRiskLevel == "Medium");
            int low = batch.Hosts.Count(h => h.OverallRiskLevel == "Low");
            int max = Math.Max(1, new[] { crit, high, med, low }.Max());
            SetBar(BarCritical, LblCriticalDist, crit, max);
            SetBar(BarHigh, LblHighDist, high, max);
            SetBar(BarMedium, LblMediumDist, med, max);
            SetBar(BarLow, LblLowDist, low, max);

            // 仪表：以最严重主机风险呈现
            var top = batch.Ordered().FirstOrDefault();
            if (top?.Result != null)
            {
                LblScore.Text = top.Result.RiskScore;
                DrawGauge(top.Result.RiskScore, top.Result.OverallRiskLevel);
                LblRiskLevel.Text = $"最高: {RiskLevelText(top.Result.OverallRiskLevel)}";
                LblScore.Foreground = RiskBrush(top.Result.OverallRiskLevel);
            }
        }

        private void DgAssets_MouseDoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
        {
            if (DgAssets.SelectedItem is not CameraHostResult hr || hr.Result == null) return;
            _lastResult = hr.Result;
            DisplayResult(hr.Result);
            BtnExport.IsEnabled = hr.Result.Findings.Any();
            AppendLog($"[*] 已下钻查看 {hr.IpAddress} 的扫描结果");
        }

        private async void BtnBatchExport_Click(object sender, RoutedEventArgs e)
        {
            if (_lastBatch == null || _lastBatch.Hosts.Count == 0) return;
            var dialog = new SaveFileDialog
            {
                Filter = "PDF 报告|*.pdf|CSV 文件|*.csv|HTML 文件|*.html",
                FileName = $"CameraBatch_{DateTime.Now:yyyyMMdd_HHmmss}",
                Title = "导出批量扫描汇总"
            };
            if (dialog.ShowDialog() != true) return;
            try
            {
                var ext = Path.GetExtension(dialog.FileName).ToLowerInvariant();
                if (ext == ".pdf")
                {
                    new CameraReportGenerator().GenerateBatchPdf(_lastBatch, dialog.FileName);
                }
                else
                {
                    string content = ext == ".html" ? GenerateBatchHtml(_lastBatch) : GenerateBatchCsv(_lastBatch);
                    await File.WriteAllTextAsync(dialog.FileName, content, new UTF8Encoding(true));
                }
                MessageBox.Show($"批量报告已导出到:\n{dialog.FileName}", "导出成功", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"导出失败: {ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private static string GenerateBatchCsv(CameraBatchResult b)
        {
            var sb = new StringBuilder();
            sb.AppendLine("IP地址,可达,品牌,总体风险,漏洞数,Critical,High,Medium,Low,耗时秒,备注");
            foreach (var h in b.Ordered())
            {
                var r = h.Result;
                string Esc(string? s) => s == null ? "" : "\"" + s.Replace("\"", "\"\"") + "\"";
                sb.AppendLine(string.Join(",",
                    Esc(h.IpAddress),
                    h.IsReachable ? "是" : "否",
                    Esc(h.Vendor),
                    Esc(h.OverallRiskLevel),
                    h.FindingCount.ToString(),
                    (r?.CriticalCount ?? 0).ToString(),
                    (r?.HighRiskCount ?? 0).ToString(),
                    (r?.MediumRiskCount ?? 0).ToString(),
                    (r?.LowRiskCount ?? 0).ToString(),
                    h.Elapsed.TotalSeconds.ToString("F1"),
                    Esc(h.Error)));
            }
            return sb.ToString();
        }

        private static string GenerateBatchHtml(CameraBatchResult b)
        {
            static string Esc(string? s) => System.Net.WebUtility.HtmlEncode(s ?? "");
            var sb = new StringBuilder();
            sb.AppendLine("<!DOCTYPE html><html><head><meta charset='UTF-8'><title>摄像头批量扫描汇总</title>");
            sb.AppendLine("<style>body{font-family:'Microsoft YaHei UI',Arial;margin:40px;background:#f5f6fa;color:#2c3e50}" +
                          "table{width:100%;border-collapse:collapse}th{background:#34495e;color:#fff;padding:8px;text-align:left}" +
                          "td{padding:8px;border-bottom:1px solid #eaecef}</style></head><body>");
            sb.AppendLine($"<h1>摄像头批量扫描汇总</h1><p>目标 {b.Total} · 在线 {b.OnlineCount} · 漏洞 {b.TotalFindings}（严重 {b.CriticalFindings} / 高危 {b.HighFindings}） · 耗时 {(int)b.Duration.TotalSeconds}s</p>");
            sb.AppendLine("<table><thead><tr><th>IP 地址</th><th>可达</th><th>品牌</th><th>风险</th><th>漏洞数</th><th>耗时(s)</th></tr></thead><tbody>");
            foreach (var h in b.Ordered())
            {
                sb.AppendLine($"<tr><td>{Esc(h.IpAddress)}</td><td>{(h.IsReachable ? "是" : "否")}</td><td>{Esc(h.Vendor)}</td>" +
                              $"<td>{Esc(h.OverallRiskLevel)}</td><td>{h.FindingCount}</td><td>{h.Elapsed.TotalSeconds:F1}</td></tr>");
            }
            sb.AppendLine("</tbody></table><p style='text-align:center;color:#7f8c8d'>由 NetSecurityScanner 生成</p></body></html>");
            return sb.ToString();
        }

        private void BtnStop_Click(object sender, RoutedEventArgs e)
        {
            _cts?.Cancel();
            AppendLog("[*] 扫描已请求停止...");
        }

        /// <summary>
        /// 弱口令爆破属于高敏感操作（最多 200 次登录尝试），勾选时强制弹授权确认，拒绝则回退为未勾选。
        /// </summary>
        private void ChkWeakPassword_Checked(object sender, RoutedEventArgs e)
        {
            var result = MessageBox.Show(
                "弱口令检测会向目标设备发起多次登录尝试（上限 200 次）。\n\n请确认：\n1. 你已获得目标网络/设备所有者的书面授权；\n2. 该操作符合所在地区法律法规。\n\n未经授权的测试行为可能构成违法。是否确认启用？",
                "授权确认 - 弱口令检测",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning);
            if (result != MessageBoxResult.Yes)
                ChkWeakPassword.IsChecked = false;
            else
                AppendLog("[!] 用户已确认授权，启用弱口令检测");
        }

        private CameraScanOptions BuildOptionsFromUi()
        {
            var vendorTag = (CmbVendor.SelectedItem as ComboBoxItem)?.Tag?.ToString();
            var isQuick = (CmbScanMode.SelectedItem as ComboBoxItem)?.Tag?.ToString() == "Quick";
            var weakPwdEnabled = ChkWeakPassword.IsChecked == true;

            var options = isQuick
                ? CameraScanOptions.CreateQuick()
                : CameraScanOptions.CreateFull(weakPwdEnabled);

            if (!string.IsNullOrEmpty(vendorTag))
                options.ForcedVendor = vendorTag;
            if (weakPwdEnabled)
                options.EnableWeakPasswordScan = true;
            return options;
        }

        private async Task RunScanAsync(string ip, CancellationToken ct)
        {
            var logger = new EmptyLogger<CameraSecurityScanner>();
            using var scanner = new CameraSecurityScanner(logger);

            var progress = new Progress<string>(msg =>
            {
                AppendLog(msg);
                if (msg.Contains("[!]") || msg.Contains("确认漏洞") || msg.Contains("发现弱口令"))
                    AppendLive(msg);
            });
            var percentProgress = new Progress<int>(p => Dispatcher.Invoke(() =>
            {
                ScanProgressBar.Value = p;
                LblProgressPercent.Text = $"{p}%";
            }));
            var options = BuildOptionsFromUi();

            try
            {
                var result = await scanner.ScanAsync(ip, ct, progress, options, percentProgress);
                _lastResult = result;
                Dispatcher.Invoke(() => DisplayResult(result));
                await SaveSessionSafeAsync(() => _history.CreateSingleSession(result, DescribeOptions(options), options.EnableWeakPasswordScan));
            }
            catch (OperationCanceledException)
            {
                AppendLog("[!] 扫描已取消");
                Dispatcher.Invoke(() => { StatusDot.Fill = (Brush)new BrushConverter().ConvertFromString("#94A3B8")!; LblStage.Text = "已取消"; });
            }
            catch (Exception ex)
            {
                AppendLog($"[×] 扫描异常: {ex.Message}");
                Dispatcher.Invoke(() => { StatusDot.Fill = (Brush)new BrushConverter().ConvertFromString("#DC2626")!; LblStage.Text = "扫描异常"; });
            }
            finally
            {
                Dispatcher.Invoke(() =>
                {
                    BtnStart.IsEnabled = true;
                    BtnStop.Visibility = Visibility.Collapsed;
                    _elapsedTimer?.Stop();
                    BtnExport.IsEnabled = _lastResult != null && _lastResult.Findings.Any();
                    if (_lastResult != null) StatusDot.Fill = (Brush)new BrushConverter().ConvertFromString("#22C55E")!;
                });
            }
        }

        // ---------------- 结果展示 ----------------
        private void DisplayResult(CameraScanResult r)
        {
            var t = r.Target;
            LblIp.Text = t.IpAddress;
            LblVendor.Text = string.IsNullOrEmpty(t.DetectedVendor) ? "未识别" : t.DetectedVendor;
            LblFirmware.Text = string.IsNullOrEmpty(t.FirmwareVersion) ? "未知" : t.FirmwareVersion;
            LblPorts.Text = t.OpenPorts.Any()
                ? string.Join(", ", t.OpenPorts.Select(p => $"{p} ({t.PortServices.GetValueOrDefault(p, "?")})"))
                : "无";
            LblHttpServer.Text = string.IsNullOrEmpty(t.HttpServerHeader) ? "—" : t.HttpServerHeader;
            LblReachable.Text = t.IsReachable ? "可达 ✓" : "不可达";
            LblReachable.Foreground = t.IsReachable
                ? (Brush)new BrushConverter().ConvertFromString("#22C55E")!
                : (Brush)new BrushConverter().ConvertFromString("#94A3B8")!;

            LblModel.Text = !string.IsNullOrEmpty(t.Model) ? t.Model
                : (!string.IsNullOrEmpty(t.HardwareVersion) ? t.HardwareVersion : "—");
            LblSerial.Text = string.IsNullOrEmpty(t.SerialNumber) ? "—" : t.SerialNumber;
            if (t.RtspAuthRequired == false)
            {
                LblRtsp.Text = "未授权访问";
                LblRtsp.Foreground = (Brush)new BrushConverter().ConvertFromString("#DC2626")!;
            }
            else if (t.RtspAuthRequired == true)
            {
                LblRtsp.Text = "已启用认证";
                LblRtsp.Foreground = (Brush)new BrushConverter().ConvertFromString("#16A34A")!;
            }
            else
            {
                LblRtsp.Text = "—";
                LblRtsp.Foreground = (Brush)new BrushConverter().ConvertFromString("#000000")!;
            }

            LblKpiReachable.Text = t.IsReachable ? "在线" : "离线";
            LblKpiTotal.Text = r.Findings.Count.ToString();
            LblKpiCritical.Text = r.CriticalCount.ToString();
            LblKpiElapsed.Text = $"{(int)(DateTime.Now - _scanStart).TotalSeconds}s";

            // 严重度分布
            int max = Math.Max(1, new[] { r.CriticalCount, r.HighRiskCount, r.MediumRiskCount, r.LowRiskCount }.Max());
            SetBar(BarCritical, LblCriticalDist, r.CriticalCount, max);
            SetBar(BarHigh, LblHighDist, r.HighRiskCount, max);
            SetBar(BarMedium, LblMediumDist, r.MediumRiskCount, max);
            SetBar(BarLow, LblLowDist, r.LowRiskCount, max);

            // 评分 + 仪表
            LblScore.Text = r.RiskScore;
            DrawGauge(r.RiskScore, r.OverallRiskLevel);
            LblRiskLevel.Text = RiskLevelText(r.OverallRiskLevel);
            LblScore.Foreground = RiskBrush(r.OverallRiskLevel);

            // 漏洞表
            _findings.Clear();
            foreach (var f in r.Findings.OrderByDescending(x => x.CvssScore))
            {
                var rec = _mlps.Map(f);
                _findings.Add(new CameraFindingRow(f, rec.Priority));
            }
            _findingsView?.Refresh();

            // 实时发现补全
            if (_live.Count == 0 && r.Findings.Any())
            {
                foreach (var f in r.Findings.OrderByDescending(x => x.CvssScore).Take(50))
                    _live.Add(new LiveItem { Text = $"{f.Name} ({f.CveId})", Severity = f.Severity });
            }
        }

        private static void SetBar(System.Windows.Controls.Border bar, TextBlock label, int count, int max)
        {
            label.Text = count.ToString();
            double w = bar.Parent is FrameworkElement p && p.ActualWidth > 0 ? p.ActualWidth : 180;
            bar.Width = Math.Max(0, (count / (double)max) * Math.Max(10, w - 8));
        }

        private static string RiskLevelText(string lvl) => lvl switch
        {
            "Critical" => "严重风险",
            "High" => "高风险",
            "Medium" => "中风险",
            "Low" => "低风险",
            _ => "安全"
        };

        private static Brush RiskBrush(string lvl) => (Brush)new BrushConverter().ConvertFromString(lvl switch
        {
            "Critical" => "#EF4444",
            "High" => "#F59E0B",
            "Medium" => "#EAB308",
            "Low" => "#22C55E",
            _ => "#94A3B8"
        })!;

        // ---------------- 环形仪表 ----------------
        private void DrawGauge(string? scoreText, string level)
        {
            var canvas = RiskGaugeCanvas;
            canvas.Children.Clear();
            const double cx = 95, cy = 95, r = 78, thick = 14;
            const double startAngle = 135, totalSweep = 270;

            // 背景轨道
            canvas.Children.Add(BuildArc(cx, cy, r, startAngle, totalSweep, "#E5E7EB", thick));

            double score = 0;
            if (scoreText != null) double.TryParse(scoreText, out score);
            score = Math.Max(0, Math.Min(100, score));

            if (scoreText != null && score > 0)
            {
                double sweep = totalSweep * (score / 100.0);
                var brush = level switch
                {
                    "Critical" => "#EF4444",
                    "High" => "#F59E0B",
                    "Medium" => "#EAB308",
                    "Low" => "#22C55E",
                    _ => "#3B82F6"
                };
                canvas.Children.Add(BuildArc(cx, cy, r, startAngle, sweep, brush, thick));
            }
        }

        private static System.Windows.Shapes.Path BuildArc(double cx, double cy, double r, double startAngle, double sweep, string color, double thick)
        {
            double startRad = startAngle * Math.PI / 180.0;
            double endAngle = startAngle + sweep;
            double endRad = endAngle * Math.PI / 180.0;

            Point start = new(cx + r * Math.Cos(startRad), cy + r * Math.Sin(startRad));
            Point end = new(cx + r * Math.Cos(endRad), cy + r * Math.Sin(endRad));

            var fig = new PathFigure { StartPoint = start, IsClosed = false };
            fig.Segments.Add(new ArcSegment
            {
                Point = end,
                Size = new Size(r, r),
                IsLargeArc = sweep > 180,
                SweepDirection = SweepDirection.Clockwise
            });
            var geo = new PathGeometry();
            geo.Figures.Add(fig);

            return new System.Windows.Shapes.Path
            {
                Data = geo,
                Stroke = (Brush)new BrushConverter().ConvertFromString(color)!,
                StrokeThickness = thick,
                StrokeStartLineCap = PenLineCap.Round,
                StrokeEndLineCap = PenLineCap.Round
            };
        }

        private void ResetUI()
        {
            LblIp.Text = "—"; LblVendor.Text = "—"; LblFirmware.Text = "—";
            LblPorts.Text = "—"; LblHttpServer.Text = "—"; LblReachable.Text = "—";
            LblModel.Text = "—"; LblSerial.Text = "—"; LblRtsp.Text = "—";
            LblRtsp.Foreground = (Brush)new BrushConverter().ConvertFromString("#000000")!;
            LblKpiReachable.Text = "—"; LblKpiTotal.Text = "0"; LblKpiCritical.Text = "0"; LblKpiElapsed.Text = "0s";
            LblScore.Text = "—"; LblRiskLevel.Text = "待扫描"; LblScore.Foreground = (Brush)new BrushConverter().ConvertFromString("#000000")!;
            LblCriticalDist.Text = LblHighDist.Text = LblMediumDist.Text = LblLowDist.Text = "0";
            BarCritical.Width = BarHigh.Width = BarMedium.Width = BarLow.Width = 0;
            ScanProgressBar.Value = 0; LblProgressPercent.Text = "0%"; LblElapsed.Text = "耗时 0s";
            DetailDrawer.Visibility = Visibility.Collapsed;
            DrawGauge(null, "待扫描");
        }

        // ---------------- 筛选 / 详情 ----------------
        private bool FilterFinding(object obj)
        {
            if (obj is not CameraFindingRow row) return false;
            var f = row.Finding;

            var sevTag = (CmbSeverityFilter?.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "All";
            if (sevTag != "All" && !string.Equals(f.Severity, sevTag, StringComparison.OrdinalIgnoreCase))
                return false;

            var kw = TxtSearch?.Text?.Trim() ?? "";
            if (kw.Length > 0)
            {
                bool hit = Contains(f.Name, kw) || Contains(f.CveId, kw) || Contains(f.Description, kw) || Contains(f.DetectionMethod, kw);
                if (!hit) return false;
            }
            return true;
        }

        private static bool Contains(string? src, string kw) =>
            !string.IsNullOrEmpty(src) && src.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0;

        private void CmbSeverityFilter_SelectionChanged(object sender, SelectionChangedEventArgs e)
            => _findingsView?.Refresh();

        private void TxtSearch_TextChanged(object sender, TextChangedEventArgs e)
            => _findingsView?.Refresh();

        private void DgFindings_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (DgFindings.SelectedItem is CameraFindingRow row)
                ShowDetail(row.Finding);
        }

        private void ShowDetail(CameraVulnFinding f)
        {
            DetailTitle.Text = string.IsNullOrEmpty(f.Name) ? "—" : f.Name;
            DetailSeverity.Text = string.IsNullOrEmpty(f.Severity) ? "—" : f.Severity;
            DetailSeverityBadge.Background = (Brush)new BrushConverter().ConvertFromString(f.Severity switch
            {
                "Critical" => "#EF4444",
                "High" => "#F59E0B",
                "Medium" => "#EAB308",
                "Low" => "#22C55E",
                _ => "#64748B"
            })!;
            DetailCve.Text = string.IsNullOrEmpty(f.CveId) ? "—" : f.CveId;
            DetailCvss.Text = $"CVSS {f.CvssScore:F1}";
            DetailDesc.Text = string.IsNullOrEmpty(f.Description) ? "—" : f.Description;
            DetailMethod.Text = string.IsNullOrEmpty(f.DetectionMethod) ? "—" : f.DetectionMethod;
            DetailEvidence.Text = string.IsNullOrEmpty(f.Evidence) ? "—" : f.Evidence;
            DetailRemedy.Text = string.IsNullOrEmpty(f.Remedy) ? "—" : f.Remedy;

            // CVE 库联动
            CveEnrichment? enrich = null;
            if (!string.IsNullOrWhiteSpace(f.CveId))
            {
                if (!_cveCache.TryGetValue(f.CveId, out enrich))
                {
                    enrich = _cveEnricher.Enrich(f);
                    _cveCache[f.CveId] = enrich;
                }
            }
            if (enrich == null)
            {
                DetailLibStatus.Text = "无 CVE";
                DetailLibBadge.Background = (Brush)new BrushConverter().ConvertFromString("#64748B")!;
                DetailLibInfo.Text = "该发现无 CVE 编号（可能为配置类问题）。";
            }
            else if (enrich.Matched)
            {
                DetailLibStatus.Text = "库内命中";
                DetailLibBadge.Background = (Brush)new BrushConverter().ConvertFromString("#22C55E")!;
                var ids = new List<string>();
                if (!string.IsNullOrEmpty(enrich.CnnvdId)) ids.Add($"CNNVD: {enrich.CnnvdId}");
                if (!string.IsNullOrEmpty(enrich.CnvdId)) ids.Add($"CNVD: {enrich.CnvdId}");
                DetailLibInfo.Text =
                    $"来源: {enrich.Source}  ·  类型: {(string.IsNullOrEmpty(enrich.VulnType) ? "—" : enrich.VulnType)}\n" +
                    (ids.Count > 0 ? string.Join("  ", ids) + "\n" : "") +
                    (string.IsNullOrEmpty(enrich.ReferenceUrl) ? "" : $"参考: {enrich.ReferenceUrl}");
            }
            else
            {
                DetailLibStatus.Text = "未收录";
                DetailLibBadge.Background = (Brush)new BrushConverter().ConvertFromString("#EAB308")!;
                DetailLibInfo.Text = $"本地漏洞库未收录 {f.CveId}（可联网更新后重试）。";
            }

            // 等保2.0 映射
            var mlps = _mlps.Map(f);
            DetailPriority.Text = $"{mlps.Priority} · {mlps.PriorityLabel}";
            DetailPriorityBadge.Background = (Brush)new BrushConverter().ConvertFromString(mlps.Priority switch
            {
                "P0" => "#EF4444",
                "P1" => "#F59E0B",
                _ => "#22C55E"
            })!;
            DetailMlpsControls.Text = mlps.Controls.Count == 0
                ? "—"
                : string.Join("；", mlps.Controls.Select(c => $"{c.Category}（{c.Clause}）"));
            DetailMlpsSummary.Text = mlps.Summary;

            DetailDrawer.Visibility = Visibility.Visible;
        }

        private void BtnCloseDetail_Click(object sender, RoutedEventArgs e)
            => DetailDrawer.Visibility = Visibility.Collapsed;

        // ---------------- 导出（TXT / HTML / JSON） ----------------
        private async void BtnExport_Click(object sender, RoutedEventArgs e)
        {
            if (_lastResult == null) return;

            var dialog = new SaveFileDialog
            {
                Filter = "PDF 报告|*.pdf|Word 报告|*.docx|文本文件|*.txt|HTML文件|*.html|JSON文件|*.json",
                FileName = $"CameraScan_{_lastResult.Target.IpAddress}_{DateTime.Now:yyyyMMdd_HHmmss}",
                Title = $"导出 {_lastResult.Target.IpAddress} 的摄像头安全报告"
            };
            if (dialog.ShowDialog() != true) return;

            try
            {
                var ext = Path.GetExtension(dialog.FileName).ToLowerInvariant();
                if (ext == ".pdf")
                {
                    new CameraReportGenerator().GeneratePdf(_lastResult, dialog.FileName);
                }
                else if (ext == ".docx")
                {
                    new CameraWordReportGenerator().GenerateWord(_lastResult, dialog.FileName);
                }
                else
                {
                    string content = ext switch
                    {
                        ".html" => GenerateHtmlReport(_lastResult),
                        ".json" => GenerateJsonReport(_lastResult),
                        _ => GenerateTextReport(_lastResult)
                    };
                    var withBom = ext == ".txt";
                    await File.WriteAllTextAsync(dialog.FileName, content, new UTF8Encoding(withBom));
                }
                MessageBox.Show($"报告已导出到:\n{dialog.FileName}", "导出成功", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"导出失败: {ex.Message}", "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private static string GenerateTextReport(CameraScanResult r)
        {
            var sb = new StringBuilder();
            sb.AppendLine("╔══════════════════════════════════════════════════╗");
            sb.AppendLine("║          摄像头安全扫描报告                       ║");
            sb.AppendLine("╚══════════════════════════════════════════════════╝");
            sb.AppendLine();
            sb.AppendLine($"扫描时间:   {r.ScanTime:yyyy-MM-dd HH:mm:ss}");
            sb.AppendLine($"目标 IP:    {r.Target.IpAddress}");
            sb.AppendLine($"总体风险:   {r.OverallRiskLevel}");
            sb.AppendLine($"风险评分:   {r.RiskScore}/100");
            sb.AppendLine();
            sb.AppendLine("── 设备信息 ──────────────────────────────────────");
            sb.AppendLine($"  品牌:       {r.Target.DetectedVendor}");
            sb.AppendLine($"  固件版本:   {r.Target.FirmwareVersion}");
            sb.AppendLine($"  硬件型号:   {r.Target.HardwareVersion}");
            sb.AppendLine($"  设备型号:   {r.Target.Model}");
            sb.AppendLine($"  序列号:     {r.Target.SerialNumber}");
            sb.AppendLine($"  开放端口:   {string.Join(", ", r.Target.OpenPorts)}");
            sb.AppendLine($"  HTTP Server:{r.Target.HttpServerHeader}");
            sb.AppendLine();
            sb.AppendLine($"── 发现漏洞 ({r.Findings.Count}) ──────────────────────────────");
            var mlpsSum = new MlpsMappingService();
            var (mp0, mp1, mp2) = mlpsSum.Summarize(r.Findings);
            sb.AppendLine($"  整改优先级: P0(紧急) {mp0}  P1(高) {mp1}  P2(中/低) {mp2}");
            sb.AppendLine($"  Critical: {r.CriticalCount}  High: {r.HighRiskCount}  Medium: {r.MediumRiskCount}  Low: {r.LowRiskCount}");
            sb.AppendLine();
            foreach (var f in r.Findings.OrderByDescending(x => x.CvssScore))
            {
                sb.AppendLine($"  ┌─ [{f.Severity}] {f.CveId} ─────────────────────");
                sb.AppendLine($"  │ 名称: {f.Name}");
                if (!string.IsNullOrEmpty(f.Description))
                    sb.AppendLine($"  │ 描述: {f.Description}");
                sb.AppendLine($"  │ CVSS: {f.CvssScore:F1}  检测方式: {f.DetectionMethod}");
                if (!string.IsNullOrEmpty(f.Evidence))
                    sb.AppendLine($"  │ 证据: {f.Evidence}");
                if (!string.IsNullOrEmpty(f.Remedy))
                    sb.AppendLine($"  │ 修复: {f.Remedy}");
                sb.AppendLine($"  └────────────────────────────────────");
                sb.AppendLine();
            }
            return sb.ToString();
        }

        private static string GenerateHtmlReport(CameraScanResult r)
        {
            static string Esc(string? s) => System.Net.WebUtility.HtmlEncode(s ?? "");
            static string Sevc(string sev) => sev switch
            {
                "Critical" => "#e74c3c",
                "High" => "#e67e22",
                "Medium" => "#f1c40f",
                "Low" => "#27ae60",
                _ => "#95a5a6"
            };

            var sb = new StringBuilder();
            sb.AppendLine("<!DOCTYPE html><html><head><meta charset='UTF-8'><title>摄像头安全扫描报告</title>");
            sb.AppendLine("<style>body{font-family:'Microsoft YaHei UI',Arial,sans-serif;margin:40px;background:#f5f6fa;color:#2c3e50}");
            sb.AppendLine(".header{background:#2c3e50;color:white;padding:24px;border-radius:8px}");
            sb.AppendLine(".card{background:white;border:1px solid #e0e3eb;border-radius:8px;padding:20px;margin:16px 0}");
            sb.AppendLine("table{width:100%;border-collapse:collapse}th{background:#34495e;color:white;padding:10px;text-align:left}");
            sb.AppendLine("td{padding:8px;border-bottom:1px solid #eaecef;vertical-align:top}");
            sb.AppendLine(".badge{color:white;padding:2px 10px;border-radius:3px;font-size:12px;font-weight:bold;white-space:nowrap}");
            sb.AppendLine("</style></head><body>");
            sb.AppendLine($"<div class='header'><h1>摄像头安全扫描报告</h1><p>目标: {Esc(r.Target.IpAddress)} &nbsp;|&nbsp; 扫描时间: {r.ScanTime:yyyy-MM-dd HH:mm:ss}</p></div>");

            sb.AppendLine("<div class='card'><h2>设备信息</h2><table><tbody>");
            sb.AppendLine($"<tr><th style='width:140px'>品牌</th><td>{Esc(r.Target.DetectedVendor)}</td></tr>");
            sb.AppendLine($"<tr><th>固件版本</th><td>{Esc(r.Target.FirmwareVersion)}</td></tr>");
            sb.AppendLine($"<tr><th>硬件型号</th><td>{Esc(r.Target.HardwareVersion)}</td></tr>");
            sb.AppendLine($"<tr><th>设备型号</th><td>{Esc(r.Target.Model)}</td></tr>");
            sb.AppendLine($"<tr><th>序列号</th><td>{Esc(r.Target.SerialNumber)}</td></tr>");
            sb.AppendLine($"<tr><th>开放端口</th><td>{Esc(string.Join(", ", r.Target.OpenPorts))}</td></tr>");
            sb.AppendLine($"<tr><th>HTTP Server</th><td>{Esc(r.Target.HttpServerHeader)}</td></tr>");
            sb.AppendLine("</tbody></table></div>");

            sb.AppendLine("<div class='card'><h2>风险概览</h2>");
            sb.AppendLine($"<p><strong>总体风险:</strong> {Esc(r.OverallRiskLevel)} &nbsp; <strong>风险评分:</strong> {Esc(r.RiskScore)}/100</p>");
            sb.AppendLine($"<p><span class='badge' style='background:#e74c3c'>Critical {r.CriticalCount}</span> ");
            sb.AppendLine($"<span class='badge' style='background:#e67e22'>High {r.HighRiskCount}</span> ");
            sb.AppendLine($"<span class='badge' style='background:#f1c40f'>Medium {r.MediumRiskCount}</span> ");
            sb.AppendLine($"<span class='badge' style='background:#27ae60'>Low {r.LowRiskCount}</span></p></div>");

            var mlpsSum = new MlpsMappingService();
            var (mp0, mp1, mp2) = mlpsSum.Summarize(r.Findings);
            sb.AppendLine("<div class='card'><h2>等保2.0 整改优先级小结</h2>");
            sb.AppendLine($"<p><span class='badge' style='background:#e74c3c'>P0 紧急 {mp0}</span> ");
            sb.AppendLine($"<span class='badge' style='background:#e67e22'>P1 高 {mp1}</span> ");
            sb.AppendLine($"<span class='badge' style='background:#27ae60'>P2 中/低 {mp2}</span></p>");
            sb.AppendLine("<p style='color:#7f8c8d;font-size:12px'>映射依据 GB/T 22239-2019 安全通用要求主要控制点，具体条款以测评标准原文为准。</p></div>");

            sb.AppendLine($"<div class='card'><h2>发现的漏洞 ({r.Findings.Count})</h2>");
            sb.AppendLine("<table><thead><tr><th>严重度</th><th>漏洞名称</th><th>CVE</th><th>CVSS</th><th>检测方式</th><th>描述 / 证据 / 修复建议</th></tr></thead><tbody>");
            foreach (var f in r.Findings.OrderByDescending(x => x.CvssScore))
            {
                sb.AppendLine("<tr>");
                sb.AppendLine($"<td><span class='badge' style='background:{Sevc(f.Severity)}'>{Esc(f.Severity)}</span></td>");
                sb.AppendLine($"<td>{Esc(f.Name)}</td>");
                sb.AppendLine($"<td style='font-family:Consolas,monospace'>{Esc(f.CveId)}</td>");
                sb.AppendLine($"<td><strong>{f.CvssScore:F1}</strong></td>");
                sb.AppendLine($"<td>{Esc(f.DetectionMethod)}</td>");
                sb.AppendLine("<td>");
                if (!string.IsNullOrEmpty(f.Description))
                    sb.AppendLine($"<div><strong>描述:</strong> {Esc(f.Description)}</div>");
                if (!string.IsNullOrEmpty(f.Evidence))
                    sb.AppendLine($"<div style='color:#7f8c8d'><strong>证据:</strong> {Esc(f.Evidence)}</div>");
                if (!string.IsNullOrEmpty(f.Remedy))
                    sb.AppendLine($"<div style='color:#27ae60'><strong>修复:</strong> {Esc(f.Remedy)}</div>");
                sb.AppendLine("</td></tr>");
            }
            sb.AppendLine("</tbody></table></div>");
            sb.AppendLine("<p style='text-align:center;color:#7f8c8d;margin-top:32px'>由 NetSecurityScanner 生成</p></body></html>");
            return sb.ToString();
        }

        private static string GenerateJsonReport(CameraScanResult r)
        {
            var report = new
            {
                generatedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                scanTime = r.ScanTime.ToString("yyyy-MM-dd HH:mm:ss"),
                target = new
                {
                    ip = r.Target.IpAddress,
                    reachable = r.Target.IsReachable,
                    vendor = r.Target.DetectedVendor,
                    firmwareVersion = r.Target.FirmwareVersion,
                    hardwareVersion = r.Target.HardwareVersion,
                    model = r.Target.Model,
                    serialNumber = r.Target.SerialNumber,
                    rtspAuthRequired = r.Target.RtspAuthRequired,
                    onvifUnauthenticated = r.Target.OnvifUnauthenticated,
                    httpServerHeader = r.Target.HttpServerHeader,
                    openPorts = r.Target.OpenPorts,
                    portServices = r.Target.PortServices
                },
                summary = new
                {
                    overallRiskLevel = r.OverallRiskLevel,
                    riskScore = r.RiskScore,
                    totalFindings = r.Findings.Count,
                    critical = r.CriticalCount,
                    high = r.HighRiskCount,
                    medium = r.MediumRiskCount,
                    low = r.LowRiskCount
                },
                findings = r.Findings.OrderByDescending(x => x.CvssScore).Select(f => new
                {
                    severity = f.Severity,
                    cveId = f.CveId,
                    name = f.Name,
                    cvssScore = f.CvssScore,
                    detectionMethod = f.DetectionMethod,
                    description = f.Description,
                    evidence = f.Evidence,
                    remedy = f.Remedy
                })
            };

            return System.Text.Json.JsonSerializer.Serialize(report, new System.Text.Json.JsonSerializerOptions
            {
                WriteIndented = true,
                Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
            });
        }
    }

    // ---------------- 辅助模型 ----------------
    public enum StageState { Pending, Active, Done, Skipped, Failed }

    public class StageChipModel : INotifyPropertyChanged
    {
        private string _name = "";
        private string _bg = "#F3F4F6";
        private string _fg = "#9CA3AF";
        private string _glyph = "○";
        private StageState _state = StageState.Pending;

        public string Name { get => _name; set { _name = value; OnChanged(nameof(Name)); } }
        public string Bg { get => _bg; set { _bg = value; OnChanged(nameof(Bg)); } }
        public string Fg { get => _fg; set { _fg = value; OnChanged(nameof(Fg)); } }
        public string Glyph { get => _glyph; set { _glyph = value; OnChanged(nameof(Glyph)); } }
        public StageState State { get => _state; set { _state = value; OnChanged(nameof(State)); } }

        public event PropertyChangedEventHandler? PropertyChanged;
        private void OnChanged(string n) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(n));
    }

    public class LiveItem
    {
        public string Text { get; set; } = "";
        public string Severity { get; set; } = "Info";
    }

    /// <summary>
    /// 漏洞表格显示行：包装原始 CameraVulnFinding，附带整改优先级。
    /// </summary>
    public class CameraFindingRow
    {
        public CameraVulnFinding Finding { get; }
        public string MlpsPriority { get; }

        public CameraFindingRow(CameraVulnFinding f, string priority)
        {
            Finding = f;
            MlpsPriority = priority;
        }

        public string Severity => Finding.Severity;
        public string Name => Finding.Name;
        public string CveId => Finding.CveId;
        public double CvssScore => Finding.CvssScore;
        public string DetectionMethod => Finding.DetectionMethod;
    }

    /// <summary>
    /// 资产台账显示行：包装 CameraAssetRecord，附评分趋势文本。
    /// </summary>
    public class LedgerRow
    {
        private readonly NetSecurityScanner.Core.Models.CameraAssetRecord _r;
        public LedgerRow(NetSecurityScanner.Core.Models.CameraAssetRecord r) => _r = r;

        public string IpAddress => _r.IpAddress;
        public string Vendor => _r.Vendor;
        public int ScanCount => _r.ScanCount;
        public string LatestRiskLevel => _r.LatestRiskLevel;
        public string LatestScore => _r.LatestScore;
        public int LatestFindingCount => _r.LatestFindingCount;
        public System.DateTime FirstSeen => _r.FirstSeen;
        public System.DateTime LastSeen => _r.LastSeen;
        public string TrendText => _r.ScoreTrend != null && _r.ScoreTrend.Count > 0
            ? string.Join(" → ", _r.ScoreTrend)
            : "—";
    }

    /// <summary>
    /// 相机扫描配置持久化模型（弱口令授权开关不持久化）。
    /// </summary>
    public class SavedOptions
    {
        public string TargetIp { get; set; } = "";
        public string VendorTag { get; set; } = "";
        public string ScanModeTag { get; set; } = "Full";
    }

    public class SeverityToBrushConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is string s)
            {
                return s switch
                {
                    "Critical" => new SolidColorBrush(Color.FromRgb(0xEF, 0x44, 0x44)),
                    "High" => new SolidColorBrush(Color.FromRgb(0xF5, 0x9E, 0x0B)),
                    "Medium" => new SolidColorBrush(Color.FromRgb(0xEA, 0xB3, 0x08)),
                    "Low" => new SolidColorBrush(Color.FromRgb(0x22, 0xC5, 0x5E)),
                    _ => new SolidColorBrush(Color.FromRgb(0x64, 0x74, 0x8B))
                };
            }
            return Brushes.Gray;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
            => throw new NotImplementedException();
    }

    internal class EmptyLogger<T> : Microsoft.Extensions.Logging.ILogger<T>
    {
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) { }
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => false;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
    }
}
