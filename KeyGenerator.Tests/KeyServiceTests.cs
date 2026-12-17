using DotNetLab.KeyGenerator.Signatures;

namespace DotNetLab.KeyGenerator.Tests;

public sealed class KeyServiceTests
{
    private IKeyService _keyService = null!;

    [SetUp]
    public void Setup() => _keyService = TestServiceProvider.CreateKeyService();

    [Test]
    public void ParseTokenShouldFailWhenSignatureIsInvalid()
    {
        var apiKeyPayload = new ApiKey.Definition
        {
            Sub = "user1",
            Scopes = ["admin"],
            Iat = 100,
            Exp = 200
        };
        var apiKey = new ApiKey { Payload = apiKeyPayload };

        var token = _keyService.CreateToken(apiKey);
        var signatureStart = token.LastIndexOf('.') + 1;
        var signatureBytes = Base64Url.Decode(token[signatureStart..]);
        signatureBytes[0] ^= 1;
        var tamperedToken = token[..signatureStart] + Base64Url.Encode(signatureBytes);

        var result = _keyService.ParseToken<ApiKey, ApiKey.Definition>(tamperedToken);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Invalid signature"));
        }
    }

    [Test]
    public void StringKeyShouldRoundTrip()
    {
        var key = new StringKey { Payload = new StringKey.Definition { Value = "Hello World" } };
        var token = _keyService.CreateToken(key);
        var result = _keyService.ParseToken<StringKey, StringKey.Definition>(token);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.True);
            Assert.That(result.Value.Payload.Value, Is.EqualTo("Hello World"));
        }
    }

    [Test]
    public void CustomKeySymmetric512ShouldWork()
    {
        var key = new CustomKey { Payload = "Secret Data" };
        var token = _keyService.CreateToken(key);
        var result = _keyService.ParseToken<CustomKey, string>(token);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.True);
            Assert.That(result.Value.Payload, Is.EqualTo("Secret Data"));
        }
    }

    [Test]
    public void ParseTokenShouldFailWhenHeadersMismatch()
    {
        var key = new StringKey { Payload = new StringKey.Definition { Value = "Hello World" } };
        var token = _keyService.CreateToken(key);

        var result = _keyService.ParseToken<ApiKey, ApiKey.Definition>(token);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Does.Contain("Headers mismatch"));
        }
    }

    [Test]
    public void ParseTokenShouldFailWhenTokenIsTooShort()
    {
        var result = _keyService.ParseToken<StringKey, StringKey.Definition>("A.B");

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Invalid token format. Expected 3 parts."));
        }
    }

    [Test]
    public void ParseTokenShouldFailWhenPayloadIsMalformed()
    {
        var key = new StringKey { Payload = new StringKey.Definition { Value = "test" } };
        var token = _keyService.CreateToken(key);

        var parts = token.Split('.');
        var invalidPayload = Base64Url.Encode("invalid"u8.ToArray());

        var tamperedToken = $"{parts[0]}.{invalidPayload}.{parts[2]}";

        var result = _keyService.ParseToken<StringKey, StringKey.Definition>(tamperedToken);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Invalid signature"));
        }
    }

    [Test]
    public void ParseTokenShouldThrowWhenAlgorithmIsNotSupported()
    {
        var service = new KeyService(new TestConfiguration(), [new Symmetric64()]);

        var apiKey = new ApiKey { Payload = new ApiKey.Definition { Sub = "1", Iat = 0, Exp = 0, Scopes = [] } };
        var token = _keyService.CreateToken(apiKey);

        Assert.That(() => service.ParseToken<ApiKey, ApiKey.Definition>(token), Throws.TypeOf<NotSupportedException>().With.Message.EqualTo("Algorithm HS256 is not supported"));
    }

    [Test]
    public void CreateTokenShouldThrowWhenAlgorithmIsNotFound()
    {
        var service = new KeyService(new TestConfiguration(), [new Symmetric64()]);
        var key = new ApiKey { Payload = new ApiKey.Definition { Sub = "1", Iat = 0, Exp = 0, Scopes = [] } };

        Assert.That(() => service.CreateToken(key), Throws.TypeOf<NotSupportedException>());
    }

    [Test]
    public void StringKeyVerifyShouldAlwaysReturnSuccess()
    {
        var key = new StringKey { Payload = new StringKey.Definition { Value = "test" } };
        var result = key.Verify(TimeProvider.System);

        Assert.That(result.IsSuccess, Is.True);
    }

    [Test]
    public void ParseTokenShouldFailWhenHeaderIsMalformedJson()
    {
        var malformedHeader = Base64Url.Encode("{ \"alg\": \"HS256\""u8.ToArray());
        var token = $"{malformedHeader}.B.C";

        var result = _keyService.ParseToken<StringKey, StringKey.Definition>(token);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Malformed json"));
        }
    }

    [Test]
    public void ParseTokenShouldFailWhenPayloadIsMalformedJson()
    {
        var key = new StringKey { Payload = new StringKey.Definition { Value = "test" } };
        var token = _keyService.CreateToken(key);
        var parts = token.Split('.');
        var malformedPayload = Base64Url.Encode("{ \"invalid\": "u8.ToArray());
        var dataToSign = $"{parts[0]}.{malformedPayload}";
        var signatureAlgorithm = new Symmetric256();
        var signatureBytes = signatureAlgorithm.Generate(dataToSign, new TestConfiguration().Secret);
        var signatureEncoded = Base64Url.Encode(signatureBytes);
        var tamperedToken = $"{dataToSign}.{signatureEncoded}";

        var result = _keyService.ParseToken<StringKey, StringKey.Definition>(tamperedToken);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Is.EqualTo("Malformed json"));
        }
    }

    [Test]
    public void ParseTokenShouldFailWhenTokenIsNull()
    {
        var result = _keyService.ParseToken<StringKey, StringKey.Definition>(null!);

        using (Assert.EnterMultipleScope())
        {
            Assert.That(result.IsSuccess, Is.False);
            Assert.That(result.Problem, Does.Contain("Invalid format"));
        }
    }
}
