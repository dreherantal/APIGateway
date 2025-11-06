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
        
        return hmacsha256.ComputeHash(Encoding.UTF8.GetBytes(message));;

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

    private  (bool success, int userId, string errorMessage) ValidateMessage(string[] segments)
    {
        bool success = false;
        int userId = 0;
        string errorMessage = string.Empty;

        if (segments.Length != 3)
        {
            errorMessage = "JWT segments count failure. It should contain three base64 encoded segments separated by a dot: header.payload.signature";

            return (success, userId, errorMessage);
        }

        if (segments[0].Length == 0 || segments[1].Length == 0 || segments[2].Length == 0)
        {
            errorMessage = "Missing some of: header, payload or signature";

            return (success, userId, errorMessage);
        }

        var header = GetHeaderFromBase64String(segments[0]);

        var payload = GetPayloadFromBase64String(segments[1]);

        if ((header.success == false) || (payload.success == false))
        {
            errorMessage = "Message decode error. Malformed JSON or not valid base64 urlsafe encoding.";

            return (success, userId, errorMessage);
        }

        if (header.headerObject?.typ != _typ | header.headerObject?.alg != _alg)
        {
            errorMessage = "Cannot validate header info.";

            return (success, userId, errorMessage);
        }

        if ((payload.payloadObject?.iat == null) ||
        (payload.payloadObject?.iat) < DateTimeOffset.UtcNow.AddMinutes(-accessTokenValidityMins).ToUnixTimeSeconds() ||
        (payload.payloadObject?.iat) > DateTimeOffset.UtcNow.ToUnixTimeSeconds())
        {
            errorMessage = "Payload expiry or issued in the future or missing.";

            return (success, userId, errorMessage);
        }

        if (payload.payloadObject?.uid is not null)
        {
            userId = (int)payload.payloadObject.uid;

            return (true, userId, errorMessage);
        }
        else
        {
            errorMessage = "Payload uid must have a value.";

            return (success, userId, errorMessage);
        }

    }
    public (bool success, int userId, string errorMessage) Validate(string JWT)
    {

        bool success = false;
        int userId = 0;
        string errorMessage = string.Empty;
        string[] segments = JWT.Split(segmentDelimiter);

        var messageValidationResult = ValidateMessage(segments);

        if (messageValidationResult.success == true)
        {
            userId = messageValidationResult.userId;

            string message = string.Join(segmentDelimiter, segments[0], segments[1]);

            byte[] hashToValidate = CreateSignature(message);

            var signatureBytes = GetBytesFromBase64String(segments[2]);

            if (signatureBytes.success == false)
            {
                errorMessage = "Signature is not in base64 urlsafe encoded format.";

                return (success, userId, errorMessage);
            }

            if (CryptographicOperations.FixedTimeEquals(hashToValidate, signatureBytes.bytes))
            {
                return (true, userId, errorMessage);
            }
            else
            {
                errorMessage = "Signature verification failed.";

                return (success, userId, errorMessage);
            }

        }
        else
        {
            errorMessage = messageValidationResult.errorMessage;

            return (false, userId, errorMessage);
        }

    }
}
