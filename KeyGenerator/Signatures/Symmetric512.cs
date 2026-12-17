using System.Security.Cryptography;
using System.Text;

namespace DotNetLab.KeyGenerator.Signatures;

public sealed record Symmetric512 : ISignature
{
    public const string AlgName = "HS512";

    string ISignature.Alg => AlgName;

    public byte[] Generate(string input, string secret) => HMACSHA512.HashData(Encoding.UTF8.GetBytes(secret), Encoding.UTF8.GetBytes(input));
}
