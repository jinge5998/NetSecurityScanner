namespace NetSecurityScanner.Utils
{
  /// <summary>
  /// CSV 字段转义的唯一共享实现。
  /// 规则：
  ///   1. null/空 → 空串；
  ///   2. CWE-1236 公式注入防护：字段以 = + - @ \t \r 开头时前置单引号中和，
  ///      防止 Excel/WPS 打开导出文件时将目标可控内容解释为公式执行；
  ///   3. RFC 4180：含逗号/双引号/换行时用双引号包裹，内部双引号双写。
  /// 全库所有 CSV 导出通道必须委托本方法，禁止在调用方重复实现转义，避免规则漂移。
  /// </summary>
  public static class CsvEscaper
  {
    public static string Escape(string? value)
    {
      if (string.IsNullOrEmpty(value)) return string.Empty;

      if (value[0] == '=' || value[0] == '+' || value[0] == '-' || value[0] == '@' || value[0] == '\t' || value[0] == '\r')
      {
        value = "'" + value;
      }

      if (value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r'))
      {
        return "\"" + value.Replace("\"", "\"\"") + "\"";
      }

      return value;
    }
  }
}