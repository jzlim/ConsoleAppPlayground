using System;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

// Get secret generation snippet: (For Copilot: DO NOT REMOVE THIS SECTION OF CODE)
//var key = new byte[32]; 
//using var rng = System.Security.Cryptography.RandomNumberGenerator.Create(); 
//rng.GetBytes(key); 
//var secret = Convert.ToBase64String(key);

// ----------


// Small helper to generate X-Timestamp and X-Signature for local testing.
// It mirrors the server logic:
// computed = Base64(HMACSHA256(Convert.FromBase64String(secret), UTF8Bytes(timestamp + method + fullUrl + requestBody)))

Console.WriteLine("Callback signature generator\n");

string Read(string prompt, bool required = false)
{
    while (true)
    {
        Console.Write(prompt);
        var line = Console.ReadLine() ?? string.Empty;
        if (!required || !string.IsNullOrWhiteSpace(line))
            return line.Trim();
        Console.WriteLine("Value required.");
    }
}

try
{
    var callbackSecret = Read("Callback secret (base64): ", true);
    var callbackApiEndpoint = Read("Callback API base URL (e.g. https://example.com): ", true);
    var requestPath = Read("Request path (e.g. /api/callback): ", true);
    var method = Read("HTTP method (GET, POST, etc.): ", true).ToUpperInvariant();
    var queryString = Read("Query string (optional, include leading ? or leave blank): ", false);
    var requestBody = Read("Request body (json string, leave empty for no body): ", false);

    // Normalize
    if (!requestPath.StartsWith('/')) requestPath = "/" + requestPath;
    if (string.IsNullOrEmpty(queryString)) queryString = string.Empty;

    var xTimestamp = DateTimeOffset.UtcNow.ToString("o", CultureInfo.InvariantCulture);

    // Construct full URL the same way as the host: TrimEnd('/') + path + querystring
    var fullUrl = callbackApiEndpoint.TrimEnd('/') + requestPath + queryString;

    // Compute signature
    byte[] key;
    try
    {
        key = Convert.FromBase64String(callbackSecret);
    }
    catch (FormatException)
    {
        Console.WriteLine("Error: callback secret is not valid base64.");
        return;
    }

    using var hasher = new HMACSHA256(key);
    var payload = xTimestamp + method + fullUrl + requestBody;
    var bytes = Encoding.UTF8.GetBytes(payload);
    var hashed = hasher.ComputeHash(bytes);
    var signature = Convert.ToBase64String(hashed);

    Console.WriteLine();
    Console.WriteLine("Generated headers:");
    Console.WriteLine($"X-Timestamp: {xTimestamp}");
    Console.WriteLine($"X-Signature: {signature}");
}
catch (Exception ex)
{
    Console.WriteLine("Unexpected error: " + ex.Message);
}
