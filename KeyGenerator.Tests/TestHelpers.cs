using DotNetLab.KeyGenerator.Signatures;

namespace DotNetLab.KeyGenerator.Tests;

public sealed class TestConfiguration : IKeyConfiguration
{
    public string Secret => "test-secret-that-is-long-enough-for-security";
}

public static class TestServiceProvider
{
    public static IKeyService CreateKeyService() => new KeyService(new TestConfiguration(), [new Symmetric64(), new Symmetric256(), new Symmetric512()]);
}

public sealed record CustomKey : Key<CustomKey, string>
{
    public override Header Header { get; } = new() { Alg = Symmetric512.AlgName, Typ = "CUSTOM" };

    public override Result Verify(TimeProvider timeProvider) => Result.Success();
}
