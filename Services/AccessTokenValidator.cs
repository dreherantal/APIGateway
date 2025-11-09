using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using APIGateway.Options;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;

namespace APIGateway.Services;

public class AccessTokenValidator(IOptions<JWTOptions> jwtOptions) : IAccessTokenValidator
{
    private readonly string accessTokenSecretKey = jwtOptions.Value.AccessTokenSecretKey;
    private readonly int accessTokenValidityMins = jwtOptions.Value.AccessTokenValidityMins;
    private const char segmentDelimiter = '.';
    private const string _typ = "JWT";
    private const string _alg = "HS256";


    private class Header
    {
        public string? typ { get; set; }
        public string? alg { get; set; }
    }

    private class Payload
    {
        public int? uid { get; set; }
        public long? iat { get; set; }
        public long? exp { get; set; }
    }

    private byte[] CreateSignature(string message)
    {
        var hmacsha256 = new HMACSHA256(Encoding.UTF8.GetBytes(accessTokenSecretKey));

        return hmacsha256.ComputeHash(Encoding.UTF8.GetBytes(message)); ;
    }
    private static (bool success, Header? headerObject) GetHeaderFromBase64String(string base64String)
    {
        try
        {
            return (true, JsonSerializer.Deserialize<Header>(Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(base64String))));
        }
        catch
        {
            return (false, null);
        }

    }
    private static (bool success, Payload? payloadObject) GetPayloadFromBase64String(string base64String)
    {
        try
        {
            return (true, JsonSerializer.Deserialize<Payload>(Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(base64String))));
        }
        catch
        {
            return (false, null);
        }

    }


    private static (bool success, byte[] bytes) GetBytesFromBase64String(string base64String)
    {
        try
        {
            byte[] bytes = WebEncoders.Base64UrlDecode(base64String);

            return (true, bytes);
        }
        catch
        {
            byte[] bytes = [];

            return (false, bytes);
        }

    }

    private static (bool success, string errorMessage) ValidateSegments(string[] segments)
    {

        if (segments.Length != 3)
        {
            return (false, "JWT segments count failure. It should contain three base64 encoded segments separated by a dot: header.payload.signature");
        }

        if (segments.Any(x => x.Length == 0))
        {
            return (false, "Missing header, payload or signature");
        }

        return (true, string.Empty);


    }

    private (bool success, int userId, string errorMessage) ValidateMessage(string[] segments)
    {
        int userId = 0;

        var header = GetHeaderFromBase64String(segments[0]);

        var payload = GetPayloadFromBase64String(segments[1]);

        if ((header.success == false) || (payload.success == false))
        {
            return (false, userId, "Message decode error. Malformed JSON invalid types or not valid base64 urlsafe encoding.");
        }

        if (header.headerObject?.typ != _typ | header.headerObject?.alg != _alg)
        {
            return (false, userId, "Cannot validate header info.");
        }

        if ((payload.payloadObject?.iat == null) ||
        (payload.payloadObject?.iat) < DateTimeOffset.UtcNow.AddMinutes(-accessTokenValidityMins).ToUnixTimeSeconds() ||
        (payload.payloadObject?.iat) > DateTimeOffset.UtcNow.ToUnixTimeSeconds())
        {
            return (false, userId, "Payload expiry or issued in the future or missing.");
        }

        if (payload.payloadObject?.uid is not null && payload.payloadObject?.uid > 0)
        {
            userId = (int)payload.payloadObject.uid;

            return (true, userId, string.Empty);
        }

        return (false, userId, "Payload uid must have a value that is greater than zero.");
    }

    private (bool success, string errorMessage) ValidateSignature(string[] segments)
    {
        byte[] messageHash = CreateSignature(string.Join(segmentDelimiter, segments[0], segments[1]));

        var (success, bytes) = GetBytesFromBase64String(segments[2]);

        if (success == false)
        {
            return (false, "Signature is not in base64 urlsafe encoded format or malformed.");
        }

        if (!CryptographicOperations.FixedTimeEquals(messageHash, bytes))
        {
            return (false, "Signature verification failed.");
        }

        return (true, string.Empty);

    }
    public (bool success, int userId, string errorMessage) Validate(string JWT)
    {

        int userId = 0;
        string errorMessage = string.Empty;
        string[] segments = JWT.Split(segmentDelimiter);


        var segmentsValidationResult = ValidateSegments(segments);

        if (segmentsValidationResult.success == false)
        {
            return (false, 0, segmentsValidationResult.errorMessage);
        }


        var messageValidationResult = ValidateMessage(segments);

        if (messageValidationResult.success == false)
        {
            return (false, userId, messageValidationResult.errorMessage);
        }

        userId = messageValidationResult.userId;


        var signatureValidationResult = ValidateSignature(segments);

        if (signatureValidationResult.success == false)
        {
            return (false, userId, signatureValidationResult.errorMessage);
        }

        return (true, userId, errorMessage);

    }
}
