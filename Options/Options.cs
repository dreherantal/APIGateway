using System.ComponentModel.DataAnnotations;


namespace APIGateway.Options;


public class APIOptions
{
    public required List<string> PublicEndpoints { get; set; }
}

public class JWTOptions
{   
    [StringLength(32)]
    public required string AccessTokenSecretKey { get; set; }
    [Range(1, int.MaxValue)]
    public required int AccessTokenValidityMins { get; set; }
    
}

