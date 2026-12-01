using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace NetSecurityScanner.Core.Services
{
    /// <summary>
    /// 摄像头批量扫描目标解析器。
    /// 支持：单 IP、CIDR（如 192.168.1.0/24）、区间（192.168.1.10-50 或 192.168.1.10-192.168.1.20），
    /// 以逗号、分号、空格或换行分隔混合输入。
    /// 解析后去重，并可选择剔除网络地址/广播地址。
    /// </summary>
    public static class CameraTargetParser
    {
        /// <summary>默认目标数量上限，防止误输入超大网段造成压力。</summary>
        public const int DefaultMaxTargets = 256;

        public class ParseResult
        {
            public List<string> Targets { get; } = new();
            /// <summary>解析过程中的提示信息（跳过项、超限等）。</summary>
            public List<string> Warnings { get; } = new();
            public bool Truncated { get; set; }
            /// <summary>输入是否包含任何公网地址。</summary>
            public bool HasPublicAddress { get; set; }
        }

        /// <summary>
        /// 解析目标字符串。
        /// </summary>
        /// <param name="input">用户输入（可含逗号/分号/空格/换行分隔的多个片段）。</param>
        /// <param name="maxTargets">数量上限。</param>
        /// <param name="excludeNetworkBroadcast">是否剔除网段的网络地址与广播地址（/31、/32 不剔除）。</param>
        public static ParseResult Parse(string? input, int maxTargets = DefaultMaxTargets, bool excludeNetworkBroadcast = true)
        {
            var result = new ParseResult();
            if (string.IsNullOrWhiteSpace(input)) return result;

            var seen = new HashSet<string>(StringComparer.Ordinal);
            var tokens = input
                .Split(new[] { ',', ';', '\r', '\n', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(t => t.Trim())
                .Where(t => t.Length > 0);

            foreach (var token in tokens)
            {
                IEnumerable<string> expanded;
                try
                {
                    expanded = ExpandToken(token, excludeNetworkBroadcast, result.Warnings);
                }
                catch (Exception ex)
                {
                    result.Warnings.Add($"无法解析 '{token}'：{ex.Message}");
                    continue;
                }

                foreach (var ip in expanded)
                {
                    if (seen.Contains(ip)) continue;
                    seen.Add(ip);
                    result.Targets.Add(ip);
                    if (IsPublicAddress(ip)) result.HasPublicAddress = true;

                    if (result.Targets.Count >= maxTargets)
                    {
                        result.Truncated = true;
                        if (!result.Warnings.Any(w => w.Contains("上限")))
                            result.Warnings.Add($"目标数量达到上限 {maxTargets}，其余已忽略。请缩小题材范围或分批扫描。");
                        return result;
                    }
                }
            }

            return result;
        }

        private static IEnumerable<string> ExpandToken(string token, bool excludeNetBcast, List<string> warnings)
        {
            // CIDR
            if (token.Contains('/'))
                return ExpandCidr(token, excludeNetBcast, warnings);

            // 区间 192.168.1.10-50 或 192.168.1.10-192.168.1.20
            int dashIdx = token.IndexOf('-');
            if (dashIdx > 0)
                return ExpandRange(token, warnings);

            // 单 IP
            if (IPAddress.TryParse(token, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork)
                return new[] { ip.ToString() };

            throw new FormatException("非法的 IP / CIDR / 区间格式");
        }

        private static IEnumerable<string> ExpandCidr(string cidr, bool excludeNetBcast, List<string> warnings)
        {
            var parts = cidr.Split('/');
            if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var baseIp) ||
                baseIp.AddressFamily != AddressFamily.InterNetwork || !int.TryParse(parts[1], out var prefix) ||
                prefix < 0 || prefix > 32)
            {
                throw new FormatException("非法的 CIDR 格式");
            }

            uint baseVal = IpToUInt(baseIp);
            int hostBits = 32 - prefix;

            // /31、/32 主机数很少，不剔除网络/广播
            bool doExclude = excludeNetBcast && hostBits >= 2;
            uint network = hostBits >= 32 ? baseVal : (baseVal & (uint.MaxValue << hostBits));

            long total = 1L << Math.Min(hostBits, 31);
            // 防御：若 hostBits 很大则先按上限截断返回，避免生成海量列表
            const long hardCap = 4096;
            long emit = Math.Min(total, hardCap);
            if (total > hardCap)
                warnings.Add($"网段 {cidr} 含 {total} 个地址，已先枚举前 {hardCap} 个用于上限判断。");

            var list = new List<string>();
            for (long i = 0; i < emit; i++)
            {
                if (doExclude && (i == 0 || i == total - 1))
                    continue; // 跳过网络地址与广播地址
                uint val = unchecked(network + (uint)i);
                list.Add(UIntToIp(val));
            }
            return list;
        }

        private static IEnumerable<string> ExpandRange(string token, List<string> warnings)
        {
            var sides = token.Split('-');
            if (sides.Length != 2) throw new FormatException("非法的区间格式");

            var left = sides[0].Trim();
            var right = sides[1].Trim();

            if (!IPAddress.TryParse(left, out var leftIp) || leftIp.AddressFamily != AddressFamily.InterNetwork)
                throw new FormatException("区间起始地址非法");

            uint startVal = IpToUInt(leftIp);
            uint endVal;

            if (right.Contains('.'))
            {
                // 完整结束 IP
                if (!IPAddress.TryParse(right, out var rightIp) || rightIp.AddressFamily != AddressFamily.InterNetwork)
                    throw new FormatException("区间结束地址非法");
                endVal = IpToUInt(rightIp);
            }
            else
            {
                // 简写结束：仅最后一段，如 192.168.1.10-50
                if (!byte.TryParse(right, out var lastOctet))
                    throw new FormatException("区间结束段非法");
                uint baseOfC = startVal & 0xFFFFFF00u; // 保留前三段
                endVal = baseOfC | lastOctet;
            }

            if (endVal < startVal) throw new FormatException("区间结束地址小于起始地址");

            long count = (long)endVal - startVal + 1;
            const long hardCap = 4096;
            if (count > hardCap)
                warnings.Add($"区间 {token} 含 {count} 个地址，已先枚举前 {hardCap} 个用于上限判断。");

            var list = new List<string>();
            long emit = Math.Min(count, hardCap);
            for (long i = 0; i < emit; i++)
                list.Add(UIntToIp(unchecked(startVal + (uint)i)));
            return list;
        }

        private static bool IsPublicAddress(string ip)
        {
            if (!IPAddress.TryParse(ip, out var addr)) return false;
            var b = addr.GetAddressBytes();
            // 私有/保留网段判断
            if (b[0] == 10) return false;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;
            if (b[0] == 192 && b[1] == 168) return false;
            if (b[0] == 127) return false;            // 环回
            if (b[0] == 169 && b[1] == 254) return false; // 链路本地
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return false; // CGNAT
            if (b[0] >= 224) return false;            // 组播/保留
            if (b[0] == 192 && b[1] == 0 && b[2] == 0) return false;
            return true;
        }

        private static uint IpToUInt(IPAddress ip)
        {
            var b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        private static string UIntToIp(uint val)
        {
            return $"{(val >> 24) & 0xFF}.{(val >> 16) & 0xFF}.{(val >> 8) & 0xFF}.{val & 0xFF}";
        }
    }
}
