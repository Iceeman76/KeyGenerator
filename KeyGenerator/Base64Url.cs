namespace DotNetLab.KeyGenerator;

public static class Base64Url
{
    public static string Encode(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string input)
    {
        var base64 = input.Replace('-', '+').Replace('_', '/');
        var padding = (base64.Length % 4) switch
        {
            2 => "==",
            3 => "=",
            _ => string.Empty
        };

        return Convert.FromBase64String(base64 + padding);
    }
}
