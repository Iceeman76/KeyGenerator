namespace DotNetLab.KeyGenerator;

public interface ISignature
{
    string Alg { get; }
    byte[] Generate(string input, string secret);
}
