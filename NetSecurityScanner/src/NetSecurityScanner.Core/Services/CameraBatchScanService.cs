using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using NetSecurityScanner.Core.Models;

namespace NetSecurityScanner.Core.Services
{
    /// <summary>
    /// 摄像头批量扫描调度服务。
    /// 对一组目标（IP/CIDR/区间解析而来）做主机级并发扫描，聚合进度，可整体取消。
    /// 单机内部扫描复用 <see cref="CameraSecurityScanner"/> 既有 7 阶段逻辑。
    /// </summary>
    public class CameraBatchScanService
    {
        private readonly ILogger<CameraSecurityScanner> _logger;

        public CameraBatchScanService(ILogger<CameraSecurityScanner> logger)
        {
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        }

        /// <summary>
        /// 批量扫描。
        /// </summary>
        /// <param name="targets">目标 IP 列表（由 <see cref="CameraTargetParser"/> 解析得到）。</param>
        /// <param name="options">单机扫描选项（同一套选项应用于所有主机）。</param>
        /// <param name="hostConcurrency">主机级并发数（默认 4）。</param>
        /// <param name="overallProgress">总体百分比进度 0-100。</param>
        /// <param name="hostProgress">单机/阶段日志回调（含主机前缀）。</param>
        /// <param name="onHostCompleted">每台主机完成时的回调（用于增量刷新 UI）。</param>
        /// <param name="cancellationToken">取消令牌。</param>
        public async Task<CameraBatchResult> ScanAsync(
            IReadOnlyList<string> targets,
            CameraScanOptions? options = null,
            int hostConcurrency = 4,
            IProgress<int>? overallProgress = null,
            IProgress<string>? hostProgress = null,
            Action<CameraHostResult>? onHostCompleted = null,
            CancellationToken cancellationToken = default)
        {
            if (targets == null || targets.Count == 0)
                return new CameraBatchResult { Cancelled = false };

            if (hostConcurrency < 1) hostConcurrency = 1;

            var batch = new CameraBatchResult { StartedAt = DateTime.Now };
            var hostResults = new CameraHostResult[targets.Count];
            int completed = 0;
            var sw = Stopwatch.StartNew();

            using var sem = new SemaphoreSlim(hostConcurrency);
            var tasks = new List<Task>(targets.Count);

            for (int i = 0; i < targets.Count; i++)
            {
                int index = i;
                string ip = targets[i];

                // 注意：不把 cancellationToken 传给 Task.Run，否则取消时委托根本不执行、
                // finally 不运行，导致 hostResults[index] 为 null 并被静默丢弃、进度不满 100。
                tasks.Add(Task.Run(async () =>
                {
                    var hostSw = Stopwatch.StartNew();
                    var hostResult = new CameraHostResult { IpAddress = ip };
                    bool acquired = false;
                    try
                    {
                        await sem.WaitAsync(cancellationToken).ConfigureAwait(false);
                        acquired = true;

                        if (cancellationToken.IsCancellationRequested)
                        {
                            hostResult.Cancelled = true;
                            return;
                        }

                        var perHost = new Progress<string>(msg => hostProgress?.Report($"[{ip}] {msg}"));
                        using var scanner = new CameraSecurityScanner(_logger);
                        var result = await scanner.ScanAsync(ip, cancellationToken, perHost, options, null)
                            .ConfigureAwait(false);
                        hostResult.Result = result;
                    }
                    catch (OperationCanceledException)
                    {
                        hostResult.Cancelled = true;
                    }
                    catch (Exception ex)
                    {
                        hostResult.Error = ex.Message;
                        _logger?.LogDebug(ex, "Batch scan host {Ip} failed", ip);
                    }
                    finally
                    {
                        hostSw.Stop();
                        hostResult.Elapsed = hostSw.Elapsed;
                        hostResults[index] = hostResult;

                        if (acquired)
                        {
                            int done = Interlocked.Increment(ref completed);
                            overallProgress?.Report((int)(done * 100.0 / targets.Count));
                            try { onHostCompleted?.Invoke(hostResult); } catch { }
                            sem.Release();
                        }
                    }
                }));
            }

            try
            {
                await Task.WhenAll(tasks).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                batch.Cancelled = true;
            }

            sw.Stop();
            batch.FinishedAt = DateTime.Now;
            batch.Hosts = hostResults.Where(h => h != null).ToList();
            batch.Cancelled = batch.Cancelled || cancellationToken.IsCancellationRequested;
            return batch;
        }
    }
}
