using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace DotNetLab.KeyGenerator;

public sealed class KeyService(IKeyConfiguration configuration, IEnumerable<ISignature> signatures) : IKeyService
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        RespectNullableAnnotations = true
    };

    public string CreateToken<TKey, TPayload>(Key<TKey, TPayload> key) where TKey : class
    {
        if (key.Payload is null)
        {
            throw new ArgumentException("Payload cannot be null.", nameof(key));
        }

        var headerEncoded = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(key.Header, Options));
        var payloadEncoded = Base64Url.Encode(JsonSerializer.SerializeToUtf8Bytes(key.Payload, Options));

        var dataToSign = $"{headerEncoded}.{payloadEncoded}";
        var signatureBytes = GetSignature(key.Header.Alg).Generate(dataToSign, configuration.Secret);
        var signatureEncoded = Base64Url.Encode(signatureBytes);

        return $"{dataToSign}.{signatureEncoded}";
    }

    public Result<TKey> ParseToken<TKey, TPayload>(string token) where TKey : Key<TKey, TPayload>, new()
    {
        try
        {
            if (string.IsNullOrEmpty(token))
            {
                return "Invalid format";
            }

            if (token.Split('.') is not [var headerEncoded, var payloadEncoded, var signatureEncoded])
            {
                return "Invalid token format. Expected 3 parts.";
            }

            var headerBytes = Base64Url.Decode(headerEncoded);
            var headerJson = Encoding.UTF8.GetString(headerBytes);
            var header = JsonSerializer.Deserialize<Header>(headerJson, Options);

            var key = new TKey();

            if (header is null || header.Equals(key.Header) is false)
            {
                return $"Headers mismatch. Expected {key.Header} but was {header}";
            }

            var signatureAlgorithm = GetSignature(header.Alg);
            var dataToVerify = $"{headerEncoded}.{payloadEncoded}";
            var expectedSignatureBytes = signatureAlgorithm.Generate(dataToVerify, configuration.Secret);
            var signatureBytes = Base64Url.Decode(signatureEncoded);

            if (CryptographicOperations.FixedTimeEquals(signatureBytes, expectedSignatureBytes) is false)
            {
                return "Invalid signature";
            }

            var payloadBytes = Base64Url.Decode(payloadEncoded);
            var payloadJson = Encoding.UTF8.GetString(payloadBytes);
            var payload = JsonSerializer.Deserialize<TPayload>(payloadJson, Options);

            if (payload is null)
            {
                return "Payload cannot be null";
            }

            return key with { Payload = payload, Token = token };
        }
        catch (JsonException)
        {
            return "Malformed json";
        }
        catch (FormatException)
        {
            return "Invalid format: invalid Base64Url encoding";
        }
    }

    private ISignature GetSignature(string algorithmName) => signatures.FirstOrDefault(signature => signature.Alg == algorithmName)
        ?? throw new NotSupportedException($"Algorithm {algorithmName} is not supported");
}
