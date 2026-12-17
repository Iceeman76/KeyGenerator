using System.Security.Cryptography;
using System.Text;

namespace DotNetLab.KeyGenerator.Signatures;

public sealed record Symmetric64 : ISignature
{
    public const string AlgName = "HS64";

    string ISignature.Alg => AlgName;

    public byte[] Generate(string input, string secret)
    {
        var hash = HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(input));

        return hash[..8];
    }
}
