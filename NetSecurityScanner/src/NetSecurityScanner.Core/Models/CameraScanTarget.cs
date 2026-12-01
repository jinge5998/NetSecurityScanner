using System.Collections.Generic;

namespace NetSecurityScanner.Core.Models
{
    public class CameraScanTarget
    {
        public string IpAddress { get; set; } = string.Empty;
        public int Port { get; set; }
        public string Protocol { get; set; } = "http";
        public string DetectedVendor { get; set; } = string.Empty;
        public string HttpBanner { get; set; } = string.Empty;
        public string HttpServerHeader { get; set; } = string.Empty;
        public string HardwareVersion { get; set; } = string.Empty;
        public string FirmwareVersion { get; set; } = string.Empty;
        public bool IsReachable { get; set; }
        public List<int> OpenPorts { get; set; } = new();
        public Dictionary<int, string> PortServices { get; set; } = new();

        /// <summary>设备序列号（ONVIF/deviceInfo 解析）。</summary>
        public string SerialNumber { get; set; } = string.Empty;

        /// <summary>MAC 地址（如从 ONVIF/HTTP 解析到）。</summary>
        public string MacAddress { get; set; } = string.Empty;

        /// <summary>设备型号（ONVIF Model 或固件探测解析）。</summary>
        public string Model { get; set; } = string.Empty;

        /// <summary>各开放端口的 TCP 连接耗时（毫秒），用于可达性/响应特征分析。</summary>
        public Dictionary<int, long> PortResponseMs { get; set; } = new();

        /// <summary>ONVIF 是否可访问且无需认证（未授权）。</summary>
        public bool OnvifUnauthenticated { get; set; }

        /// <summary>ONVIF 设备信息服务地址（若发现）。</summary>
        public string OnvifDeviceServiceUrl { get; set; } = string.Empty;

        /// <summary>探测到的 RTSP 流路径列表。</summary>
        public List<string> RtspPaths { get; set; } = new();

        /// <summary>RTSP 是否需要认证。</summary>
        public bool? RtspAuthRequired { get; set; }

        /// <summary>额外的指纹证据（favicon 哈希、登录页特征等）。</summary>
        public List<string> FingerprintEvidence { get; set; } = new();
    }
}
