using System.Text.Json;
using DotNetLab.KeyGenerator.Signatures;

namespace DotNetLab.KeyGenerator.Tests;

public sealed class AdditionalCoverageTests
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private IKeyService _keyService = null!;

    [SetUp]
    public void Setup() => _keyService = TestServiceProvider.CreateKeyService();

    [Test]
    public void ParseTokenShouldFailWhenPayloadIsTamperedButSignatureKept()
    {
        var apiKeyPayload = new ApiKey.Definition
        {
            Sub = "user1",
            Scopes = ["read"],
            Iat = 0,
            Exp = 9999999999
        };
        var apiKey = new ApiKey { Payload = apiKeyPayload };

        var token = _keyService.CreateToken(apiKey);
        var parts = token.Split('.');

        var tamperedPayload = new ApiKey.Definition
        {
            Sub = "admin",
            Scopes = ["admin"],
            Iat = 0,
            Exp = 9999999999
        };

        var tamperedPayloadEncoded = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(tamperedPayload, JsonOptions));
        var tamperedToken = $"{parts[0]}.{tamperedPayloadEncoded}.{parts[2]}";
        var result = _keyService.ParseToken<ApiKey, ApiKey.Definition>(tamperedToken);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Invalid signature"));
        }
    }

    [Test]
    public void ParseTokenShouldPreserveAllFieldsAndTokenOnRoundTrip()
    {
        var originalPayload = new ApiKey.Definition
        {
            Sub = "user123",
            Scopes = ["read", "write", "admin"],
            Iat = 1716750000,
            Exp = 1716753600
        };
        var original = new ApiKey { Payload = originalPayload };

        var token = _keyService.CreateToken(original);
        var result = _keyService.ParseToken<ApiKey, ApiKey.Definition>(token);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.True);
            Assert.That(result.Value.Payload.Sub, Is.EqualTo("user123"));
            Assert.That(result.Value.Payload.Scopes, Is.EqualTo(["read", "write", "admin"]));
            Assert.That(result.Value.Payload.Iat, Is.EqualTo(1716750000));
            Assert.That(result.Value.Payload.Exp, Is.EqualTo(1716753600));
            Assert.That(result.Value.Token, Is.EqualTo(token));
        }
    }

    [Test]
    public void ParseTokenShouldFailWhenTokenIsEmptyString()
    {
        var result = _keyService.ParseToken<StringKey, StringKey.Definition>(string.Empty);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Invalid format"));
        }
    }

    [Test]
    public void ParseTokenShouldFailWhenTokenHasFourParts()
    {
        var result = _keyService.ParseToken<StringKey, StringKey.Definition>("A.B.C.D");

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Invalid token format. Expected 3 parts."));
        }
    }

    [Test]
    public void ParseTokenShouldFailWhenTokenHasSinglePart()
    {
        var result = _keyService.ParseToken<StringKey, StringKey.Definition>("A");

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Invalid token format. Expected 3 parts."));
        }
    }

    [Test]
    public void ParseTokenShouldFailWhenHeaderIsNotValidBase64Url()
    {
        var result = _keyService.ParseToken<StringKey, StringKey.Definition>("!!!.B.C");

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Does.StartWith("Invalid format:"));
        }
    }

    [Test]
    public void ParseTokenShouldFailWhenSignaturePartIsNotValidBase64Url()
    {
        var key = new StringKey { Payload = new StringKey.Definition { Value = "x" } };
        var token = _keyService.CreateToken(key);
        var parts = token.Split('.');

        var tokenWithInvalidSignatureEncoding = $"{parts[0]}.{parts[1]}.!!!";
        var result = _keyService.ParseToken<StringKey, StringKey.Definition>(tokenWithInvalidSignatureEncoding);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Does.StartWith("Invalid format:"));
        }
    }

    [Test]
    public void Base64UrlEncodeShouldNotContainPaddingOrUnsafeChars()
    {
        for (var length = 0; length <= 10; length++)
        {
            var bytes = new byte[length];

            for (var index = 0; index < length; index++)
            {
                bytes[index] = (byte)(index * 31 + 7);
            }

            var encoded = Base64Url.Encode(bytes);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(encoded, Does.Not.Contain("="), $"length={length}");
                Assert.That(encoded, Does.Not.Contain("+"), $"length={length}");
                Assert.That(encoded, Does.Not.Contain("/"), $"length={length}");
            }
        }
    }

    [Test]
    public void Base64UrlRoundTripShouldPreserveBytes()
    {
        for (var length = 0; length <= 10; length++)
        {
            var bytes = new byte[length];

            for (var index = 0; index < length; index++)
            {
                bytes[index] = (byte)(index * 17 + 3);
            }

            var encoded = Base64Url.Encode(bytes);
            var decoded = Base64Url.Decode(encoded);

            Assert.That(decoded, Is.EqualTo(bytes), $"length={length}");
        }
    }

    [Test]
    public void VerifyShouldSucceedWhenIatIsInFutureButExpIsAlsoInFuture()
    {
        var now = TestClock.UtcNow;
        var apiKeyPayload = new ApiKey.Definition
        {
            Sub = "user1",
            Scopes = ["read"],
            Iat = now.AddHours(1).ToUnixTimeSeconds(),
            Exp = now.AddHours(2).ToUnixTimeSeconds()
        };
        var apiKey = new ApiKey { Payload = apiKeyPayload };

        var result = apiKey.Verify(TestClock.Provider);

        Assert.That(result.IsSuccess, Is.True);
    }

    [Test]
    public void VerifyShouldFailWhenExpEqualsNow()
    {
        var nowSeconds = TestClock.UtcNow.ToUnixTimeSeconds();
        var apiKeyPayload = new ApiKey.Definition
        {
            Sub = "user1",
            Scopes = ["read"],
            Iat = nowSeconds - 10,
            Exp = nowSeconds
        };
        var apiKey = new ApiKey { Payload = apiKeyPayload };

        var result = apiKey.Verify(TestClock.Provider);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Expired"));
        }
    }

    [Test]
    public void VerifyShouldFailWhenExpAndIatAreBothInPast()
    {
        var timestamp = TestClock.UtcNow.AddDays(-1).ToUnixTimeSeconds();
        var apiKeyPayload = new ApiKey.Definition
        {
            Sub = "user1",
            Scopes = ["read"],
            Iat = timestamp,
            Exp = timestamp
        };
        var apiKey = new ApiKey { Payload = apiKeyPayload };

        var result = apiKey.Verify(TestClock.Provider);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Expired"));
        }
    }

    [Test]
    public void ParseTokenShouldSucceedWhenParsedByDifferentServiceInstanceWithSameSecret()
    {
        var creator = TestServiceProvider.CreateKeyService();
        var parser = TestServiceProvider.CreateKeyService();

        var apiKeyPayload = new ApiKey.Definition
        {
            Sub = "stateless-user",
            Scopes = ["read"],
            Iat = 1,
            Exp = 9999999999
        };
        var apiKey = new ApiKey { Payload = apiKeyPayload };

        var token = creator.CreateToken(apiKey);
        var result = parser.ParseToken<ApiKey, ApiKey.Definition>(token);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.True);
            Assert.That(result.Value.Payload.Sub, Is.EqualTo("stateless-user"));
        }
    }

    private sealed class OtherSecretConfiguration : IKeyConfiguration
    {
        public string Secret => "completely-different-secret-that-is-long-enough";
    }

    [Test]
    public void ParseTokenShouldFailWhenSecretDiffers()
    {
        var creator = _keyService;
        var parser = new KeyService(new OtherSecretConfiguration(), [new Symmetric64(), new Symmetric256(), new Symmetric512()]);

        var apiKeyPayload = new ApiKey.Definition
        {
            Sub = "user1",
            Scopes = ["read"],
            Iat = 0,
            Exp = 9999999999
        };
        var apiKey = new ApiKey { Payload = apiKeyPayload };

        var token = creator.CreateToken(apiKey);
        var result = parser.ParseToken<ApiKey, ApiKey.Definition>(token);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Invalid signature"));
        }
    }

    [Test]
    public void ParseTokenShouldFailWhenAlgIsNone()
    {
        var header = new Header { Alg = "none", Typ = "API" };
        var headerEncoded = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(header, JsonOptions));

        var payload = new ApiKey.Definition
        {
            Sub = "attacker",
            Scopes = ["admin"],
            Iat = 0,
            Exp = 9999999999
        };

        var payloadEncoded = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(payload, JsonOptions));
        var token = $"{headerEncoded}.{payloadEncoded}.";

        var result = _keyService.ParseToken<ApiKey, ApiKey.Definition>(token);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Does.Contain("Headers mismatch"));
        }
    }

    [Test]
    public void StringKeyShouldRoundTripWithUnicodePayload()
    {
        const string value = "😀 åäö ✓ 漢字 — Unicode!";
        var key = new StringKey { Payload = new StringKey.Definition { Value = value } };

        var token = _keyService.CreateToken(key);
        var result = _keyService.ParseToken<StringKey, StringKey.Definition>(token);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.True);
            Assert.That(result.Value.Payload.Value, Is.EqualTo(value));
        }
    }

    [Test]
    public void StringKeyShouldRoundTripWithLargePayload()
    {
        var value = new string('x', 8 * 1024);
        var key = new StringKey { Payload = new StringKey.Definition { Value = value } };

        var token = _keyService.CreateToken(key);
        var result = _keyService.ParseToken<StringKey, StringKey.Definition>(token);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.True);
            Assert.That(result.Value.Payload.Value, Is.EqualTo(value));
        }
    }
}
