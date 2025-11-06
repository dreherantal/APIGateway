using System;

namespace APIGateway.Services;

public interface IAccessTokenValidator
{
    (bool success, int userId, string errorMessage) Validate(string JWT);
}
