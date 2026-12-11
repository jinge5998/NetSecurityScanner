using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using NetSecurityScanner.Core.Models;

namespace NetSecurityScanner.Core.Services
{
    public class CameraSecurityScanner : IDisposable
    {
        private readonly HttpClient _httpClient;
        private readonly ILogger<CameraSecurityScanner> _logger;
        private readonly List<CameraVulnerability> _vulnerabilities = new();
        private readonly List<CameraFingerprint> _fingerprints = new();
        private readonly List<CameraWeakPasswordEntry> _weakPasswords = new();
        private readonly HikvisionPoC _hikvisionPoC;
        private readonly DahuaPoC _dahuaPoC;
        // 摄像头常见端口全谱：Web 管理、RTSP、ONVIF、各厂商 SDK、文件/远程服务
        private static readonly int[] CommonPorts = {
            80, 443, 81, 88, 554, 1935,          // Web / RTSP / RTMP
            8000, 8001, 8080, 8081, 8443, 8888,  // HTTP 备用 / HTTPS
            8200, 37777, 37778, 34567,           // 海康 / 大华 / 雄迈
            9000, 9001, 6036, 7001, 7002,        // 其他厂商
            3702,                                 // ONVIF discovery
            22, 21, 23,                          // SSH / FTP / Telnet
            389, 445, 873, 5000                  // 目录 / SMB / rsync / UPnP
        };
        private const int MaxBruteForceAttempts = 200;
        private const int BruteForceDelayMs = 250;   // 尝试间隔，降低对目标设备影响

        public CameraSecurityScanner(ILogger<CameraSecurityScanner> logger)
        {
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));
            var handler = new SocketsHttpHandler
            {
                ConnectTimeout = TimeSpan.FromSeconds(5),
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                SslOptions = new SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = delegate { return true; },
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                }
            };
            _httpClient = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(15)
            };
            _httpClient.DefaultRequestHeaders.Add("User-Agent", "Mozilla/5.0 NetSecurityScanner/1.0");
            _hikvisionPoC = new HikvisionPoC(_httpClient, logger);
            _dahuaPoC = new DahuaPoC(_httpClient, logger);
            LoadDatabases();
        }

        private void LoadDatabases()
        {
            try
            {
                var dataDir = Path.Combine(AppContext.BaseDirectory, "Data");
                if (!Directory.Exists(dataDir))
                {
                    foreach (var dir in Directory.GetDirectories(AppContext.BaseDirectory, "Data", SearchOption.AllDirectories))
                    {
                        dataDir = dir;
                        break;
                    }
                }

                var vulnFile = Path.Combine(dataDir, "CameraVulnerabilityDB.json");
                if (File.Exists(vulnFile))
                {
                    var json = File.ReadAllText(vulnFile);
                    var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                    _vulnerabilities.AddRange(JsonSerializer.Deserialize<List<CameraVulnerability>>(json, opts) ?? new());
                    _logger.LogInformation("Loaded {Count} camera vulnerabilities", _vulnerabilities.Count);
                }

                var fpFile = Path.Combine(dataDir, "CameraFingerprintDB.json");
                if (File.Exists(fpFile))
                {
                    var json = File.ReadAllText(fpFile);
                    var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                    var loaded = JsonSerializer.Deserialize<List<CameraFingerprint>>(json, opts) ?? new();
                    _fingerprints.AddRange(loaded);
                    _logger.LogInformation("Loaded {Count} camera fingerprints", _fingerprints.Count);
                }

                var wpFile = Path.Combine(dataDir, "CameraWeakPasswordDict.json");
                if (File.Exists(wpFile))
                {
                    var json = File.ReadAllText(wpFile);
                    var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
                    _weakPasswords.AddRange(JsonSerializer.Deserialize<List<CameraWeakPasswordEntry>>(json, opts) ?? new());
                    _logger.LogInformation("Loaded {Count} weak password entries", _weakPasswords.Count);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to load camera databases");
            }
        }

        public async Task<CameraScanResult> ScanAsync(
            string ipAddress,
            CancellationToken cancellationToken = default,
            IProgress<string>? progress = null,
            CameraScanOptions? options = null,
            IProgress<int>? percentProgress = null)
        {
            if (string.IsNullOrWhiteSpace(ipAddress))
                throw new ArgumentException("IP地址不能为空", nameof(ipAddress));

            options ??= new CameraScanOptions();

            var target = new CameraScanTarget { IpAddress = ipAddress };
            var result = new CameraScanResult { Target = target };

            percentProgress?.Report(0);
            progress?.Report($"[*] 开始扫描 {ipAddress} ...");
            if (!string.IsNullOrEmpty(options.ForcedVendor))
            {
                progress?.Report($"[*] 手动指定品牌: {options.ForcedVendor}（跳过指纹品牌识别）");
            }
            progress?.Report(options.EnablePoCDetection ? "[*] 扫描模式: 完整" : "[*] 扫描模式: 快速");

            target.IsReachable = await PingAsync(ipAddress, cancellationToken);
            if (!target.IsReachable)
            {
                progress?.Report($"[!] {ipAddress} 不可达，但继续尝试端口扫描...");
            }

            progress?.Report("[*] 阶段1/7: 端口扫描...");
            await PortScanAsync(target, cancellationToken);
            percentProgress?.Report(25);
            if (!target.OpenPorts.Any())
            {
                progress?.Report("[!] 未发现开放端口，扫描终止");
                percentProgress?.Report(100);
                return result;
            }
            progress?.Report($"[+] 发现 {target.OpenPorts.Count} 个开放端口: {string.Join(", ", target.OpenPorts)}");

            progress?.Report("[*] 阶段2/7: ONVIF 发现探测...");
            await OnvifDiscoveryAsync(target, result.Findings, cancellationToken, progress);
            percentProgress?.Report(35);

            // 手动指定品牌优先：跳过指纹库品牌匹配，但仍采集 HTTP banner/Server 头
            if (!string.IsNullOrEmpty(options.ForcedVendor))
            {
                target.DetectedVendor = options.ForcedVendor;
            }

            progress?.Report("[*] 阶段3/7: HTTP 指纹识别...");
            await HttpFingerprintAsync(target, cancellationToken, skipVendorDetection: !string.IsNullOrEmpty(options.ForcedVendor));
            percentProgress?.Report(50);
            progress?.Report($"[+] 识别设备品牌: {(string.IsNullOrEmpty(target.DetectedVendor) ? "未知" : target.DetectedVendor)}");

            progress?.Report("[*] 阶段4/7: 固件信息探测...");
            await FirmwareProbeAsync(target, cancellationToken);
            percentProgress?.Report(60);

            if (options.EnablePoCDetection)
            {
                progress?.Report("[*] 阶段5/7: 漏洞 PoC 检测...");
                await VulnDetectionAsync(target, result.Findings, cancellationToken, progress);
                progress?.Report($"[+] 发现 {result.Findings.Count} 个漏洞");
            }
            else
            {
                progress?.Report("[*] 阶段5/7: 漏洞 PoC 检测...（快速模式已跳过）");
            }
            percentProgress?.Report(80);

            progress?.Report("[*] 阶段6/7: RTSP 认证检测...");
            await RtspAuthCheckAsync(target, result.Findings, cancellationToken, progress);
            percentProgress?.Report(90);

            if (options.EnableWeakPasswordScan)
            {
                progress?.Report("[*] 阶段7/7: 弱口令检测...");
                if (target.OpenPorts.Any(p => p is 80 or 81 or 88 or 443 or 8080 or 8443 or 8000 or 8001 or 8200 or 37777 or 37778 or 34567))
                {
                    await WeakPasswordScanAsync(target, result.Findings, cancellationToken, progress);
                }
                else
                {
                    progress?.Report("  → 无 Web/SDK 管理端口开放，跳过弱口令检测");
                }
            }
            else
            {
                progress?.Report("[*] 阶段7/7: 弱口令检测...（未启用，如需检测请勾选弱口令选项）");
            }

            ApplyPortBasedFindings(target, result.Findings);

            percentProgress?.Report(100);
            progress?.Report($"[✓] 扫描完成！风险等级: {result.OverallRiskLevel}, 风险评分: {result.RiskScore}/100");
            return result;
        }

        private void ApplyPortBasedFindings(CameraScanTarget target, List<CameraVulnFinding> findings)
        {
            if (target.OpenPorts.Contains(23) && !findings.Any(f => f.CveId == "TELNET-OPEN-001"))
            {
                findings.Add(new CameraVulnFinding
                {
                    CveId = "TELNET-OPEN-001",
                    Name = "Telnet 服务开放",
                    Severity = "Medium",
                    CvssScore = 5.0,
                    Vendor = target.DetectedVendor,
                    Confirmed = true,
                    DetectionMethod = "PortCheck",
                    Evidence = "端口 23 开放",
                    Remedy = "关闭 Telnet 服务，使用 SSH 替代"
                });
            }
            if (target.OpenPorts.Contains(21) && !findings.Any(f => f.CveId == "FTP-OPEN-001"))
            {
                findings.Add(new CameraVulnFinding
                {
                    CveId = "FTP-OPEN-001",
                    Name = "FTP 服务开放",
                    Severity = "High",
                    CvssScore = 7.0,
                    Vendor = target.DetectedVendor,
                    Confirmed = true,
                    DetectionMethod = "PortCheck",
                    Evidence = "端口 21 开放",
                    Remedy = "关闭 FTP 服务，改用 SFTP 或 FTPS"
                });
            }
            if (target.OpenPorts.Contains(80) && !target.OpenPorts.Contains(443) && !findings.Any(f => f.CveId == "HTTP-PLAIN-001"))
            {
                findings.Add(new CameraVulnFinding
                {
                    CveId = "HTTP-PLAIN-001",
                    Name = "未加密 HTTP 管理",
                    Severity = "Medium",
                    CvssScore = 5.0,
                    Vendor = target.DetectedVendor,
                    Confirmed = true,
                    DetectionMethod = "PortCheck",
                    Evidence = "仅 HTTP(80) 开放，无 HTTPS(443)",
                    Remedy = "启用 HTTPS，配置 TLS 1.2+，禁用 HTTP 或重定向至 HTTPS"
                });
            }
        }

        private static async Task<bool> PingAsync(string ip, CancellationToken ct)
        {
            try
            {
                using var ping = new Ping();
                var reply = await ping.SendPingAsync(ip, 3000);
                return reply.Status == IPStatus.Success;
            }
            catch
            {
                return false;
            }
        }

        private async Task PortScanAsync(CameraScanTarget target, CancellationToken ct)
        {
            var bag = new ConcurrentBag<(int port, string service, long ms)>();
            using var sem = new SemaphoreSlim(50);

            await Task.WhenAll(CommonPorts.Select(async port =>
            {
                await sem.WaitAsync(ct);
                try
                {
                    using var tcp = new TcpClient();
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(3000);
                    var sw = System.Diagnostics.Stopwatch.StartNew();
                    try
                    {
                        await tcp.ConnectAsync(target.IpAddress, port).WaitAsync(cts.Token);
                        if (tcp.Connected)
                        {
                            sw.Stop();
                            bag.Add((port, PortToService(port), sw.ElapsedMilliseconds));
                        }
                    }
                    catch (OperationCanceledException) { if (ct.IsCancellationRequested) throw; }
                    catch { }
                }
                catch (OperationCanceledException) { if (ct.IsCancellationRequested) throw; }
                catch { }
                finally
                {
                    sem.Release();
                }
            }));

            foreach (var (port, svc, ms) in bag.OrderBy(x => x.port))
            {
                target.OpenPorts.Add(port);
                target.PortServices[port] = svc;
                target.PortResponseMs[port] = ms;
            }
        }

        private static string PortToService(int port) => port switch
        {
            21 => "FTP",
            22 => "SSH",
            23 => "Telnet",
            80 => "HTTP",
            81 => "HTTP-Alt",
            88 => "HTTP-Alt",
            389 => "LDAP",
            443 => "HTTPS",
            445 => "SMB",
            554 => "RTSP",
            873 => "rsync",
            1935 => "RTMP",
            3702 => "ONVIF-Discovery",
            5000 => "UPnP",
            6036 => "Config",
            7001 => "SDK",
            7002 => "SDK-SSL",
            8000 => "Hikvision SDK",
            8001 => "Hikvision SDK-Alt",
            8080 => "HTTP-Proxy",
            8081 => "HTTP-Alt",
            8200 => "Hikvision",
            8443 => "HTTPS-Alt",
            8888 => "HTTP-Alt",
            9000 => "RTSP-Alt",
            9001 => "SDK-Alt",
            34567 => "Xiongmai SDK",
            37777 => "Dahua SDK",
            37778 => "Dahua SDK-Alt",
            _ => "Unknown"
        };

        private async Task OnvifDiscoveryAsync(
            CameraScanTarget target,
            List<CameraVulnFinding> findings,
            CancellationToken ct,
            IProgress<string>? progress)
        {
            if (!target.OpenPorts.Contains(3702)) return;

            try
            {
                using var udp = new UdpClient();
                var endpoint = new IPEndPoint(IPAddress.Parse(target.IpAddress), 3702);

                var probe = @"<?xml version=""1.0"" encoding=""UTF-8""?>
<s:Envelope xmlns:s=""http://www.w3.org/2003/05/soap-envelope"" xmlns:a=""http://schemas.xmlsoap.org/ws/2004/08/addressing"">
<s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>
<a:MessageID>urn:uuid:" + Guid.NewGuid() + @"</a:MessageID>
<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To></s:Header>
<s:Body><Probe xmlns=""http://schemas.xmlsoap.org/ws/2005/04/discovery"">
<d:Types xmlns:d=""http://schemas.xmlsoap.org/ws/2005/04/discovery"">dn:NetworkVideoTransmitter</d:Types>
</Probe></s:Body></s:Envelope>";

                var bytes = Encoding.UTF8.GetBytes(probe);
                await udp.SendAsync(bytes, bytes.Length, endpoint);

                var receiveTask = udp.ReceiveAsync();
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(5000);
                var result = await receiveTask.WaitAsync(cts.Token);
                var response = Encoding.UTF8.GetString(result.Buffer);

                if (response.Contains("ProbeMatches") || response.Contains("NetworkVideoTransmitter"))
                {
                    progress?.Report("  [+] ONVIF 设备发现成功");

                    var mfgMatch = Regex.Match(response, @"Manufacturer[^>]*>([^<]+)<");
                    if (mfgMatch.Success && string.IsNullOrEmpty(target.DetectedVendor))
                    {
                        target.DetectedVendor = mfgMatch.Groups[1].Value.Trim();
                    }

                    var modelMatch = Regex.Match(response, @"Model[^>]*>([^<]+)<");
                    if (modelMatch.Success)
                    {
                        target.HardwareVersion = modelMatch.Groups[1].Value.Trim();
                        target.Model = modelMatch.Groups[1].Value.Trim();
                    }

                    // 从 ProbeMatch 中提取设备服务 XAddr（用于后续 GetDeviceInformation）
                    var xaddrMatch = Regex.Match(response, @"XAddrs>([^<]+)<");
                    if (xaddrMatch.Success)
                    {
                        var addrs = xaddrMatch.Groups[1].Value.Trim().Split(new[] { ' ', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                        if (addrs.Length > 0) target.OnvifDeviceServiceUrl = addrs[0];
                    }
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "ONVIF discovery failed for {Ip}", target.IpAddress);
            }

            // 第二阶段：通过 ONVIF Device Service 尝试 GetDeviceInformation（未授权访问检测）
            await OnvifDeviceInfoAsync(target, findings, ct, progress);
        }

        /// <summary>
        /// 通过 ONVIF Device Service 的 GetDeviceInformation 获取设备信息。
        /// 若无需认证即可返回 Manufacturer/Model/FirmwareVersion/SerialNumber，则标记 ONVIF 未授权访问。
        /// ONVIF 设备服务通常在各 HTTP 管理端口或 80/2020/8080 的 /onvif/device_service。
        /// </summary>
        private async Task OnvifDeviceInfoAsync(
            CameraScanTarget target,
            List<CameraVulnFinding> findings,
            CancellationToken ct,
            IProgress<string>? progress)
        {
            // 候选设备服务地址：ProbeMatch 中提取的 XAddr 优先，否则枚举常见路径
            var candidates = new List<string>();
            if (!string.IsNullOrEmpty(target.OnvifDeviceServiceUrl))
                candidates.Add(target.OnvifDeviceServiceUrl);

            var httpPorts = target.OpenPorts.Where(p => p is 80 or 81 or 88 or 8080 or 8081 or 8000 or 8200 or 8443 or 443 or 2020 or 8899).ToList();
            foreach (var p in httpPorts)
            {
                var scheme = (p == 443 || p == 8443) ? "https" : "http";
                candidates.Add($"{scheme}://{target.IpAddress}:{p}/onvif/device_service");
            }
            if (!candidates.Any()) return;

            var soapBody =
                @"<?xml version=""1.0"" encoding=""UTF-8""?>
<s:Envelope xmlns:s=""http://www.w3.org/2003/05/soap-envelope"">
  <s:Body xmlns:tds=""http://www.onvif.org/ver10/device/wsdl"">
    <tds:GetDeviceInformation/>
  </s:Body>
</s:Envelope>";

            foreach (var url in candidates.Distinct())
            {
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(4000);
                    using var content = new StringContent(soapBody, Encoding.UTF8, "application/soap+xml");
                    using var resp = await _httpClient.PostAsync(url, content, cts.Token);
                    if (!resp.IsSuccessStatusCode) continue;

                    var body = await resp.Content.ReadAsStringAsync(ct);
                    if (!body.Contains("GetDeviceInformationResponse") && !body.Contains("Manufacturer"))
                        continue;

                    // 解析设备信息
                    string Field(string name)
                    {
                        var m = Regex.Match(body, $@"<[^>]*{name}[^>]*>([^<]+)</");
                        return m.Success ? m.Groups[1].Value.Trim() : string.Empty;
                    }

                    var mfg = Field("Manufacturer");
                    var model = Field("Model");
                    var fw = Field("FirmwareVersion");
                    var sn = Field("SerialNumber");
                    var hw = Field("HardwareId");

                    if (!string.IsNullOrEmpty(mfg) && string.IsNullOrEmpty(target.DetectedVendor))
                        target.DetectedVendor = mfg;
                    if (!string.IsNullOrEmpty(model)) { target.Model = model; target.HardwareVersion = model; }
                    if (!string.IsNullOrEmpty(fw)) target.FirmwareVersion = fw;
                    if (!string.IsNullOrEmpty(sn)) target.SerialNumber = sn;
                    if (!string.IsNullOrEmpty(hw) && string.IsNullOrEmpty(target.HardwareVersion)) target.HardwareVersion = hw;

                    // 无需认证即返回设备信息 → ONVIF 未授权
                    target.OnvifUnauthenticated = true;
                    target.OnvifDeviceServiceUrl = url;
                    progress?.Report($"  [!] ONVIF 未授权：无需认证可读取设备信息（{url}）");

                    findings.Add(new CameraVulnFinding
                    {
                        CveId = "ONVIF-ANON-001",
                        Name = "ONVIF 未授权访问",
                        Description = "设备的 ONVIF Device Service 未启用认证，任意访问者可调用 GetDeviceInformation 读取厂商、型号、固件与序列号，并可进一步枚举媒体配置、探测视频流。",
                        Severity = "Medium",
                        CvssScore = 5.3,
                        Vendor = target.DetectedVendor,
                        Confirmed = true,
                        DetectionMethod = "ONVIF-GetDeviceInformation",
                        Evidence = $"ONVIF GetDeviceInformation 未认证成功: 厂商={mfg}, 型号={model}, 固件={fw}, SN={sn}",
                        Remedy = "为 ONVIF 服务启用 WS-UsernameToken 认证并设置强口令；限制 ONVIF 服务仅内网访问；升级固件修复已知未授权问题"
                    });
                    return;
                }
                catch (OperationCanceledException) { }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "ONVIF device info probe failed: {Url}", url);
                }
            }
        }

        private async Task HttpFingerprintAsync(CameraScanTarget target, CancellationToken ct, bool skipVendorDetection = false)
        {
            var httpPorts = target.OpenPorts.Where(p => p is 80 or 443 or 81 or 8080 or 8443 or 8000 or 8200).ToList();
            if (!httpPorts.Any()) return;

            foreach (var port in httpPorts)
            {
                var scheme = port == 443 || port == 8443 ? "https" : "http";
                var url = $"{scheme}://{target.IpAddress}:{port}/";
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(5000);
                    using var resp = await _httpClient.GetAsync(url, cts.Token);
                    target.Port = port;
                    target.Protocol = scheme;
                    target.HttpServerHeader = resp.Headers.Server?.ToString() ?? string.Empty;

                    if (resp.Content.Headers.ContentType?.MediaType?.Contains("text/html") == true)
                    {
                        using var stream = await resp.Content.ReadAsStreamAsync(ct);
                        using var reader = new StreamReader(stream);
                        target.HttpBanner = (await reader.ReadToEndAsync()) ?? string.Empty;
                    }
                    else
                    {
                        target.HttpBanner = await resp.Content.ReadAsStringAsync(ct);
                    }

                    // 手动指定品牌时跳过指纹库品牌匹配（仍保留上方 Server头/Banner 采集）
                    if (!skipVendorDetection)
                    {
                        foreach (var fp in _fingerprints)
                        {
                            var hay = $"{target.HttpServerHeader} {target.HttpBanner}";
                            if (fp.HttpPatterns.Any(p => hay.Contains(p, StringComparison.OrdinalIgnoreCase))
                                || fp.HttpServer.Any(s => target.HttpServerHeader.Contains(s, StringComparison.OrdinalIgnoreCase)))
                            {
                                target.DetectedVendor = fp.Vendor;
                                _logger.LogInformation("Fingerprint matched: {Vendor}", fp.Vendor);
                                return;
                            }
                        }
                    }

                    if (!string.IsNullOrEmpty(target.DetectedVendor)) return;

                    // 手动指定品牌时同样跳过关键词回退匹配
                    if (!skipVendorDetection)
                    {
                        var lowerBanner = target.HttpBanner.ToLowerInvariant();
                        if (lowerBanner.Contains("hikvision") || lowerBanner.Contains("hik-vision") || target.HttpServerHeader.Contains("App-webs"))
                            target.DetectedVendor = "Hikvision";
                        else if (lowerBanner.Contains("dahua") || lowerBanner.Contains("lechange") || lowerBanner.Contains("smartpss"))
                            target.DetectedVendor = "Dahua";
                        else if (lowerBanner.Contains("axis"))
                            target.DetectedVendor = "Axis";
                        else if (lowerBanner.Contains("uniview") || lowerBanner.Contains("宇视"))
                            target.DetectedVendor = "Uniview";
                        else if (lowerBanner.Contains("tp-link"))
                            target.DetectedVendor = "TP-Link";
                        else if (lowerBanner.Contains("ezviz") || lowerBanner.Contains("萤石"))
                            target.DetectedVendor = "EZVIZ";
                        else if (lowerBanner.Contains("xiongmai") || lowerBanner.Contains("xmtech"))
                            target.DetectedVendor = "Xiongmai";
                        else if (lowerBanner.Contains("vivotek"))
                            target.DetectedVendor = "Vivotek";
                        else if (lowerBanner.Contains("bosch"))
                            target.DetectedVendor = "Bosch";
                        else if (lowerBanner.Contains("hanwha") || lowerBanner.Contains("wisenet"))
                            target.DetectedVendor = "Hanwha";
                    }

                    if (!string.IsNullOrEmpty(target.DetectedVendor)) return;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    _logger.LogDebug(ex, "HTTP probe failed on port {Port}", port);
                }
            }

            // favicon 指纹证据（补充品牌识别）
            await CollectFaviconEvidenceAsync(target, ct);
        }

        /// <summary>
        /// 采集 favicon.ico 的 MD5 作为指纹证据，并按已知哈希/登录路径补充品牌线索。
        /// </summary>
        private async Task CollectFaviconEvidenceAsync(CameraScanTarget target, CancellationToken ct)
        {
            var httpPorts = target.OpenPorts.Where(p => p is 80 or 81 or 88 or 8000 or 8080 or 443 or 8443).ToList();
            foreach (var port in httpPorts)
            {
                var scheme = (port == 443 || port == 8443) ? "https" : "http";
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(3500);
                    using var resp = await _httpClient.GetAsync($"{scheme}://{target.IpAddress}:{port}/favicon.ico", cts.Token);
                    if (!resp.IsSuccessStatusCode) continue;
                    var bytes = await resp.Content.ReadAsByteArrayAsync(ct);
                    if (bytes.Length < 16) continue;

                    using var md5 = System.Security.Cryptography.MD5.Create();
                    var hash = BitConverter.ToString(md5.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
                    target.FingerprintEvidence.Add($"favicon:{port}:{hash}");
                    break;
                }
                catch (OperationCanceledException) { }
                catch (Exception ex)
                {
                    _logger.LogDebug(ex, "favicon probe failed on port {Port}", port);
                }
            }
        }

        private async Task FirmwareProbeAsync(CameraScanTarget target, CancellationToken ct)
        {
            if (string.IsNullOrEmpty(target.DetectedVendor) || target.Port == 0) return;

            var probes = new List<string>();
            if (target.DetectedVendor == "Hikvision")
            {
                probes.Add($"{target.Protocol}://{target.IpAddress}:{target.Port}/ISAPI/System/deviceInfo");
                probes.Add($"{target.Protocol}://{target.IpAddress}:{target.Port}/doc/page/login.asp");
                probes.Add($"{target.Protocol}://{target.IpAddress}:{target.Port}/");
            }
            else if (target.DetectedVendor == "Dahua")
            {
                probes.Add($"{target.Protocol}://{target.IpAddress}:{target.Port}/RPC2_Login");
                probes.Add($"{target.Protocol}://{target.IpAddress}:{target.Port}/");
            }
            else if (target.DetectedVendor == "Axis")
            {
                probes.Add($"{target.Protocol}://{target.IpAddress}:{target.Port}/axis-cgi/param.cgi?action=list&group=Properties");
            }
            else if (target.DetectedVendor == "Uniview")
            {
                probes.Add($"{target.Protocol}://{target.IpAddress}:{target.Port}/ISAPI/System/deviceInfo");
            }
            else
            {
                probes.Add($"{target.Protocol}://{target.IpAddress}:{target.Port}/");
            }

            foreach (var url in probes)
            {
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(4000);
                    using var resp = await _httpClient.GetAsync(url, cts.Token);
                    if (!resp.IsSuccessStatusCode && resp.StatusCode != HttpStatusCode.Unauthorized) continue;

                    var body = await resp.Content.ReadAsStringAsync(ct);
                    ParseDeviceFields(target, body);
                }
                catch { }
            }
        }

        /// <summary>
        /// 从 deviceInfo XML / JSON / HTML 中解析多字段（厂商/型号/固件/序列号/硬件）。
        /// 兼容海康 ISAPI 与 ONVIF 的 deviceInfo 结构。
        /// </summary>
        private static void ParseDeviceFields(CameraScanTarget target, string body)
        {
            if (string.IsNullOrWhiteSpace(body)) return;

            string Field(params string[] names)
            {
                foreach (var n in names)
                {
                    // XML 标签形式 <deviceName>xxx</deviceName> 或属性 "deviceName":"xxx"
                    var m = Regex.Match(body, $@"<[^>]*{n}[^>]*>([^<]+)</", RegexOptions.IgnoreCase);
                    if (m.Success && !string.IsNullOrWhiteSpace(m.Groups[1].Value)) return m.Groups[1].Value.Trim();
                    var j = Regex.Match(body, $@"""{n}""\s*:\s*""([^""]+)""", RegexOptions.IgnoreCase);
                    if (j.Success && !string.IsNullOrWhiteSpace(j.Groups[1].Value)) return j.Groups[1].Value.Trim();
                }
                return string.Empty;
            }

            var fw = Field("firmwareVersion", "softwareVersion", "version");
            if (!string.IsNullOrEmpty(fw) && Regex.IsMatch(fw, @"\d")) target.FirmwareVersion = fw;

            var model = Field("model", "deviceModel", "productName");
            if (!string.IsNullOrEmpty(model)) { target.Model = model; if (string.IsNullOrEmpty(target.HardwareVersion)) target.HardwareVersion = model; }

            var vendor = Field("manufacturer", "deviceName", "vendor");
            if (!string.IsNullOrEmpty(vendor) && string.IsNullOrEmpty(target.DetectedVendor)) target.DetectedVendor = vendor;

            var sn = Field("serialNumber", "serialNo");
            if (!string.IsNullOrEmpty(sn)) target.SerialNumber = sn;

            var hw = Field("hardwareId", "hardwareVersion");
            if (!string.IsNullOrEmpty(hw) && string.IsNullOrEmpty(target.HardwareVersion)) target.HardwareVersion = hw;
        }

        private async Task VulnDetectionAsync(
            CameraScanTarget target,
            List<CameraVulnFinding> findings,
            CancellationToken ct,
            IProgress<string>? progress)
        {
            var vendor = target.DetectedVendor;

            if (vendor == "Hikvision")
            {
                progress?.Report("  → 执行海康 CVE PoC (CVE-2021-36260, CVE-2017-7921, CVE-2021-36261, CVE-2020-25078)...");
                var hikFindings = await _hikvisionPoC.RunAllAsync(target, ct);
                findings.AddRange(hikFindings);
            }
            else if (vendor == "Dahua")
            {
                progress?.Report("  → 执行大华 CVE PoC (CVE-2021-33044, CVE-2021-33045, CVE-2022-30563)...");
                var dahuaFindings = await _dahuaPoC.RunAllAsync(target, ct);
                findings.AddRange(dahuaFindings);
            }

            foreach (var vuln in _vulnerabilities.Where(v =>
                         string.Equals(v.AffectedVendor, vendor, StringComparison.OrdinalIgnoreCase) ||
                         v.AffectedVendor == "通用" || v.AffectedVendor == "多厂商"))
            {
                if (findings.Any(f => f.CveId == vuln.CveId)) continue;

                progress?.Report($"  → 匹配漏洞库: {vuln.Name} ({vuln.CveId})...");

                var confirmed = await GenericPoCAsync(target, vuln, ct);
                if (confirmed)
                {
                    findings.Add(new CameraVulnFinding
                    {
                        CveId = vuln.CveId,
                        Name = vuln.Name,
                        Description = vuln.Description,
                        Severity = vuln.Severity,
                        CvssScore = vuln.CvssScore,
                        Vendor = vuln.AffectedVendor,
                        Confirmed = true,
                        DetectionMethod = "GenericPoC",
                        Evidence = $"PoC verification succeeded for {vuln.CveId}",
                        Remedy = vuln.Solution
                    });
                    progress?.Report($"  [!] 确认漏洞: {vuln.CveId}");
                }
            }
        }

        private async Task<bool> GenericPoCAsync(CameraScanTarget target, CameraVulnerability vuln, CancellationToken ct)
        {
            if (target.Port == 0) return false;
            if (!vuln.PoCEndpoints.Any() || string.IsNullOrEmpty(vuln.VerificationPattern)) return false;

            foreach (var endpoint in vuln.PoCEndpoints)
            {
                var url = $"{target.Protocol}://{target.IpAddress}:{target.Port}{endpoint}";
                try
                {
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(5000);

                    using var req = new HttpRequestMessage(
                        new HttpMethod(vuln.PoCMethod ?? "GET"), url);

                    // PoC 附加头（如 CVE-2018-9995 需要 Cookie: uid=admin）
                    foreach (var kv in vuln.PoCHeaders)
                        req.Headers.TryAddWithoutValidation(kv.Key, kv.Value);

                    if (vuln.PoCMethod.Equals("POST", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(vuln.PoCPayload))
                    {
                        var mediaType = string.IsNullOrEmpty(vuln.PoCContentType) ? "application/xml" : vuln.PoCContentType;
                        req.Content = new StringContent(vuln.PoCPayload, Encoding.UTF8, mediaType);
                    }

                    using var resp = await _httpClient.SendAsync(req, cts.Token);

                    if (!resp.IsSuccessStatusCode && resp.StatusCode != HttpStatusCode.Unauthorized && resp.StatusCode != HttpStatusCode.Forbidden)
                        continue;

                    var body = await resp.Content.ReadAsStringAsync(ct);
                    if (body.Contains(vuln.VerificationPattern, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
                catch (OperationCanceledException) { throw; }
                catch { }
            }
            return false;
        }

        private async Task RtspAuthCheckAsync(
            CameraScanTarget target,
            List<CameraVulnFinding> findings,
            CancellationToken ct,
            IProgress<string>? progress)
        {
            var rtspPorts = target.OpenPorts.Where(p => p is 554 or 9000 or 8554 or 10554).ToList();
            if (!rtspPorts.Any()) return;

            progress?.Report("  → 检测 RTSP 认证状态与流路径...");

            // 常见各厂商流路径
            // RTSP 流路径字典（参考 Cameradar 路由字典与各厂商公开文档）
            var pathCandidates = new[]
            {
                // 通用
                "/stream1", "/stream", "/live", "/play", "/video1", "/media", "/rtsp",
                // 海康 Hikvision
                "/h264/ch1/main/av_stream", "/h264/ch1/sub/av_stream", "/Streaming/Channels/101",
                "/Streaming/Channels/102", "/ISAPI/Streaming/channels/101",
                // 大华 Dahua
                "/cam/realmonitor?channel=1&subtype=0", "/cam/realmonitor?channel=1&subtype=1",
                "/live/ch00_0", "/live/ch00_1", "/live/ch0_0",
                // ONVIF
                "/onvif/profile1/media.smp", "/onvif/media", "/onvif1", "/onvif2",
                // 宇视 Uniview
                "/media/video1", "/unicast/c1/s0/live",
                // 简短编号型（杂牌/DVR 常用）
                "/1", "/0", "/11", "/12", "/av0_0", "/av1_0", "/videoMain", "/video",
                "/h264", "/h264_1", "/ch0_0", "/ch01", "/ch1", "/channel1",
                // 其他常见
                "/rtsp_live1", "/stream0", "/live1.sdp", "/live.sdp", "/test.sdp",
                "/mpeg4/1/media.amp", "/mp4", "/v1", "/feed1", "/ipcam", "/mobilenew",
                "/user=admin_password=_channel=1_stream=0_.sdp",
                "/user=admin_password=12345_channel=1_stream=0_.sdp"
            };

            bool authDetected = false;
            bool anonConfirmed = false;
            string confirmedPath = "";

            foreach (var port in rtspPorts)
            {
                int tried = 0;
                foreach (var path in pathCandidates)
                {
                    if (ct.IsCancellationRequested) return;
                    // 已确认设备启用认证 → 无需穷举全部路径，跳到下一端口
                    if (authDetected) break;
                    // 控制单端口尝试次数：防止大字典 × 慢超时拖垮批量扫描
                    if (tried >= 20) break;
                    tried++;
                    var result = await ProbeRtspAsync(target.IpAddress, port, path, ct);
                    if (result.status == "anonymous")
                    {
                        anonConfirmed = true;
                        confirmedPath = $"rtsp://{target.IpAddress}:{port}{path}";
                        target.RtspPaths.Add(confirmedPath);
                        if (!string.IsNullOrEmpty(result.sdpInfo))
                            target.FingerprintEvidence.Add($"rtsp-sdp:{result.sdpInfo}");
                        break;
                    }
                    else if (result.status == "auth")
                    {
                        authDetected = true;
                        target.RtspAuthRequired = true;
                    }
                }
                if (anonConfirmed) break;
            }

            if (anonConfirmed)
            {
                target.RtspAuthRequired = false;
                findings.Add(new CameraVulnFinding
                {
                    CveId = "RTSP-ANON-001",
                    Name = "RTSP 未授权访问",
                    Description = "RTSP 视频流无需认证即可访问，任意访问者可拉取实时监控画面，存在严重隐私泄露风险。",
                    Severity = "High",
                    CvssScore = 7.5,
                    Vendor = target.DetectedVendor,
                    Confirmed = true,
                    Evidence = $"RTSP DESCRIBE 返回 200 OK，无需认证即可获取视频流: {confirmedPath}",
                    DetectionMethod = "RTSPProbe",
                    Remedy = "启用 RTSP 认证，设置强密码；如需公网访问请使用 VPN"
                });
                progress?.Report($"  [!] RTSP 未授权访问确认: {confirmedPath}");
            }
            else if (authDetected)
            {
                progress?.Report("  [+] RTSP 已启用认证 (401)");
            }
        }

        /// <summary>
        /// 向给定 RTSP 路径发送 DESCRIBE，返回认证状态与 SDP 特征。
        /// status: anonymous(200)/auth(401/403)/notfound(404/454)/error
        /// </summary>
        private async Task<(string status, string sdpInfo)> ProbeRtspAsync(string ip, int port, string path, CancellationToken ct)
        {
            try
            {
                using var tcp = new TcpClient();
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(4000);
                await tcp.ConnectAsync(ip, port).WaitAsync(cts.Token);

                using var stream = tcp.GetStream();
                var probeUri = $"rtsp://{ip}:{port}{path}";
                var request = $"DESCRIBE {probeUri} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: NetSecurityScanner\r\nAccept: application/sdp\r\n\r\n";
                var data = Encoding.ASCII.GetBytes(request);
                await stream.WriteAsync(data, cts.Token);

                var buffer = new byte[8192];
                var read = await stream.ReadAsync(buffer, 0, buffer.Length, cts.Token);
                var response = Encoding.ASCII.GetString(buffer, 0, read);

                if (!response.StartsWith("RTSP/1.0")) return ("error", "");

                var firstLine = response.Split('\n')[0];
                if (firstLine.Contains("200"))
                {
                    // 解析 SDP：编码格式 o=/m= 行，作为指纹证据
                    var mLine = Regex.Match(response, @"m=video[^\r\n]*");
                    var encodings = new List<string>();
                    foreach (Match c in Regex.Matches(response, @"a=rtpmap:\d+\s+([A-Za-z0-9/]+)"))
                        encodings.Add(c.Groups[1].Value);
                    var info = mLine.Success ? mLine.Value.Trim() : "";
                    if (encodings.Any()) info += " codecs=" + string.Join(",", encodings.Distinct().Take(4));
                    return ("anonymous", info);
                }
                if (firstLine.Contains("401") || firstLine.Contains("403"))
                    return ("auth", "");
                return ("notfound", "");
            }
            catch (OperationCanceledException) { return ("error", ""); }
            catch { return ("error", ""); }
        }

        private async Task WeakPasswordScanAsync(
            CameraScanTarget target,
            List<CameraVulnFinding> findings,
            CancellationToken ct,
            IProgress<string>? progress)
        {
            var entries = _weakPasswords.Where(w =>
                string.Equals(w.Vendor, target.DetectedVendor, StringComparison.OrdinalIgnoreCase) ||
                w.Vendor == "通用").ToList();

            if (!entries.Any()) return;

            progress?.Report($"  → 弱口令爆破（{entries.Count} 组字典）...");
            int attempts = 0, confirmed = 0;

            foreach (var entry in entries)
            {
                foreach (var user in entry.Usernames)
                {
                    foreach (var pwd in entry.Passwords)
                    {
                        if (ct.IsCancellationRequested) return;
                        attempts++;
                        if (attempts > MaxBruteForceAttempts)
                        {
                            progress?.Report($"  [!] 超过最大尝试次数 {MaxBruteForceAttempts}，停止爆破");
                            goto DONE;
                        }

                        try
                        {
                            // 轻微间隔，降低对目标设备的压力并规避触发账户锁定/频率限制
                            if (attempts > 1) await Task.Delay(BruteForceDelayMs, ct);

                            var success = false;
                            string evidence = string.Empty;

                            if (target.DetectedVendor == "Hikvision")
                            {
                                (success, evidence) = await TryHikvisionLoginAsync(target, user, pwd, ct);
                            }
                            else if (target.DetectedVendor == "Dahua")
                            {
                                (success, evidence) = await TryDahuaLoginAsync(target, user, pwd, ct);
                            }
                            else
                            {
                                (success, evidence) = await TryGenericHttpAuthAsync(target, user, pwd, ct);
                            }

                            if (success)
                            {
                                confirmed++;
                                findings.Add(new CameraVulnFinding
                                {
                                    // 稳定指纹：基于用户名（不含口令），保证跨会话差异比对正确
                                    CveId = $"WEAK-PWD-{user}",
                                    Name = "弱口令",
                                    Severity = "Critical",
                                    CvssScore = 9.8,
                                    Vendor = target.DetectedVendor,
                                    Confirmed = true,
                                    Evidence = evidence,
                                    DetectionMethod = "BruteForce",
                                    Remedy = "立即修改默认口令为 12 位以上强密码（大小写+数字+特殊字符）"
                                });
                                progress?.Report($"  [!] 发现弱口令: {user}/****");
                            }
                        }
                        catch (OperationCanceledException) { throw; }
                        catch { }
                    }
                }
            }
        DONE:
            progress?.Report($"  → 弱口令尝试: {attempts} 次, 发现: {confirmed} 个");
        }

        private async Task<(bool success, string evidence)> TryHikvisionLoginAsync(
            CameraScanTarget target, string user, string pwd, CancellationToken ct)
        {
            var loginUrl = $"{target.Protocol}://{target.IpAddress}:{target.Port}/ISAPI/Security/users/login";
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(3000);

            var auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{pwd}"));
            using var request = new HttpRequestMessage(HttpMethod.Get, loginUrl);
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", auth);

            using var resp = await _httpClient.SendAsync(request, cts.Token);
            if (resp.IsSuccessStatusCode)
            {
                return (true, $"Hikvision Basic 认证成功 - 用户名: {user}, 密码: ****");
            }
            return (false, string.Empty);
        }

        private async Task<(bool success, string evidence)> TryDahuaLoginAsync(
            CameraScanTarget target, string user, string pwd, CancellationToken ct)
        {
            var loginUrl = $"{target.Protocol}://{target.IpAddress}:{target.Port}/RPC2_Login";
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(3000);

            var payload = $"{{\"method\":\"global.login\",\"params\":{{\"authorityType\":0,\"passwordType\":\"Plain\",\"userName\":\"{user}\",\"password\":\"{pwd}\"}},\"id\":1}}";
            var content = new StringContent(payload, Encoding.UTF8, "application/json");
            using var resp = await _httpClient.PostAsync(loginUrl, content, cts.Token);
            var body = await resp.Content.ReadAsStringAsync(ct);

            if (body.Contains("\"result\":0") || body.Contains("session"))
            {
                return (true, $"Dahua RPC2 登录成功 - 用户名: {user}, 密码: ****");
            }
            return (false, string.Empty);
        }

        private async Task<(bool success, string evidence)> TryGenericHttpAuthAsync(
            CameraScanTarget target, string user, string pwd, CancellationToken ct)
        {
            var loginUrl = $"{target.Protocol}://{target.IpAddress}:{target.Port}/";
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(3000);

            var auth = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{pwd}"));
            using var request = new HttpRequestMessage(HttpMethod.Get, loginUrl);
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", auth);

            using var resp = await _httpClient.SendAsync(request, cts.Token);
            if (resp.IsSuccessStatusCode)
            {
                var body = await resp.Content.ReadAsStringAsync(ct);
                if (body.Contains("login", StringComparison.OrdinalIgnoreCase) == false &&
                    body.Length > 200)
                {
                    return (true, $"HTTP Basic 认证成功 - 用户名: {user}, 密码: ****");
                }
            }
            return (false, string.Empty);
        }

        public void Dispose()
        {
            _httpClient.Dispose();
        }
    }
}