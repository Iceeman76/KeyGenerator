using System.Security.Cryptography;
using System.Text;

namespace DotNetLab.KeyGenerator.Signatures;

public sealed record Symmetric256 : ISignature
{
    public const string AlgName = "HS256";

    string ISignature.Alg => AlgName;

    public byte[] Generate(string input, string secret) => HMACSHA256.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(input));
}
