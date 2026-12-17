using System.Text.Json;
using Base64UrlCodec = System.Buffers.Text.Base64Url;

namespace DotNetLab.KeyGenerator.Tests;

public sealed class TokenStructureTests
{
    private IKeyService _keyService = null!;

    [SetUp]
    public void Setup() => _keyService = TestServiceProvider.CreateKeyService();

    [Test]
    public void ApiKeyShouldUseExpectedTokenStructure()
    {
        var apiKeyPayload = new ApiKey.Definition
        {
            Sub = "user-123",
            Scopes = ["read", "write"],
            Iat = 1716750000,
            Exp = 1716753600
        };
        var apiKey = new ApiKey { Payload = apiKeyPayload };

        var token = _keyService.CreateToken(apiKey);
        var parts = token.Split('.');

        using (Assert.EnterMultipleScope())
        {
            Assert.That(parts, Has.Length.EqualTo(3));

            using var header = JsonDocument.Parse(Base64UrlCodec.DecodeFromChars(parts[0]));

            Assert.That(header.RootElement.GetProperty("alg").GetString(), Is.EqualTo("HS256"));
            Assert.That(header.RootElement.GetProperty("typ").GetString(), Is.EqualTo("API"));

            using var payload = JsonDocument.Parse(Base64UrlCodec.DecodeFromChars(parts[1]));

            Assert.That(payload.RootElement.GetProperty("sub").GetString(), Is.EqualTo("user-123"));
            Assert.That(payload.RootElement.GetProperty("iat").GetInt64(), Is.EqualTo(1716750000));
            Assert.That(payload.RootElement.GetProperty("exp").GetInt64(), Is.EqualTo(1716753600));

            Assert.That(parts[0], Does.Not.Contain("="));
            Assert.That(parts[1], Does.Not.Contain("="));
            Assert.That(parts[2], Does.Not.Contain("="));
        }
    }

    [Test]
    public void StringKeyShouldUseExpectedTokenStructure()
    {
        var key = new StringKey { Payload = new StringKey.Definition { Value = "test-payload" } };

        var token = _keyService.CreateToken(key);
        var parts = token.Split('.');

        using (Assert.EnterMultipleScope())
        {
            Assert.That(parts, Has.Length.EqualTo(3));

            using var header = JsonDocument.Parse(Base64UrlCodec.DecodeFromChars(parts[0]));

            Assert.That(header.RootElement.GetProperty("alg").GetString(), Is.EqualTo("HS256"));
            Assert.That(header.RootElement.GetProperty("typ").GetString(), Is.EqualTo("STRING"));

            using var payload = JsonDocument.Parse(Base64UrlCodec.DecodeFromChars(parts[1]));

            Assert.That(payload.RootElement.GetProperty("value").GetString(), Is.EqualTo("test-payload"));

            Assert.That(parts[0], Does.Not.Contain("="));
            Assert.That(parts[1], Does.Not.Contain("="));
            Assert.That(parts[2], Does.Not.Contain("="));
        }
    }
}
