using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Soenneker.Utils.Jwt.Abstract;
using System;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.Tasks;

namespace Soenneker.Utils.Test.AuthHandler;

/// <summary>
/// Represents the test auth handler.
/// </summary>
public sealed class TestAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly IJwtUtil _jwtUtil;

    private const string _objectIdentifierClaim = "http://schemas.microsoft.com/identity/claims/objectidentifier";

    private const string _authorizationHeader = "Authorization";
    private const string _authorizationUserIdHeader = "AuthorizationUserId";
    private const string _authorizationEmailHeader = "AuthorizationEmail";
    private const string _authorizationRolesHeader = "AuthorizationRoles";

    private const string _defaultRole = "Admin";

    // Avoid allocating this failure string path repeatedly.
    private static readonly Task<AuthenticateResult> _sMissingAuthFail =
        Task.FromResult(AuthenticateResult.Fail("User id/Email was not found in headers, and no JWT set on request"));

    public TestAuthHandler(IJwtUtil jwtUtil, IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder) : base(options,
        logger, encoder)
    {
        _jwtUtil = jwtUtil;
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // Use Handler's Request/Context - no IHttpContextAccessor needed.
        IHeaderDictionary headers = Request.Headers;

        if (headers.TryGetValue(_authorizationUserIdHeader, out StringValues userIdValues))
            return BuildAuthResultFromHeaders(headers, userIdValues);

        if (headers.TryGetValue(_authorizationHeader, out StringValues authorizationValues))
            return BuildAuthResultFromJwt(authorizationValues);

        return _sMissingAuthFail;
    }

    private Task<AuthenticateResult> BuildAuthResultFromHeaders(IHeaderDictionary headers, StringValues userIdValues)
    {
        // StringValues is a struct, Count is cheap, indexer returns string?
        string userId = userIdValues.Count > 0 ? (userIdValues[0] ?? string.Empty) : string.Empty;

        var identity = new ClaimsIdentity("Test");
        AddClaim(identity, _objectIdentifierClaim, userId);

        if (headers.TryGetValue(_authorizationEmailHeader, out StringValues emailValues) && emailValues.Count > 0)
        {
            AddClaim(identity, ClaimTypes.Email, emailValues[0] ?? string.Empty);
        }

        // Prefer multi-value header: AuthorizationRoles: Admin
        // AuthorizationRoles: Manager
        // AuthorizationRoles: Billing
        //
        // Still support comma-separated in each value for convenience.
        if (headers.TryGetValue(_authorizationRolesHeader, out StringValues roleValues) && roleValues.Count > 0)
        {
            AddRoles(identity, roleValues);
        }
        else
        {
            AddClaim(identity, ClaimTypes.Role, _defaultRole);
        }

        var principal = new ClaimsPrincipal(identity);
        var ticket = new AuthenticationTicket(principal, Scheme.Name);

        return Task.FromResult(AuthenticateResult.Success(ticket));
    }

    // Assigning the subject at construction avoids cloning the claim when it is added.
    private static void AddClaim(ClaimsIdentity identity, string type, string value) =>
        identity.AddClaim(new Claim(type, value, ClaimValueTypes.String, ClaimsIdentity.DefaultIssuer, ClaimsIdentity.DefaultIssuer, identity));

    private static void AddRoles(ClaimsIdentity identity, StringValues roleValues)
    {
        for (int i = 0; i < roleValues.Count; i++)
        {
            string? roles = roleValues[i];
            if (string.IsNullOrEmpty(roles))
                continue;

            if (roles == _defaultRole)
            {
                AddClaim(identity, ClaimTypes.Role, _defaultRole);
                continue;
            }

            if (!roles.Contains(',') && !char.IsWhiteSpace(roles[0]) && !char.IsWhiteSpace(roles[^1]))
            {
                AddClaim(identity, ClaimTypes.Role, roles);
                continue;
            }

            ReadOnlySpan<char> text = roles;
            foreach (Range range in text.Split(','))
            {
                ReadOnlySpan<char> role = text[range].Trim();
                if (role.IsEmpty)
                    continue;

                string value = role.Length == roles.Length ? roles
                    : role.SequenceEqual(_defaultRole) ? _defaultRole : role.ToString();
                AddClaim(identity, ClaimTypes.Role, value);
            }
        }
    }

    private Task<AuthenticateResult> BuildAuthResultFromJwt(StringValues authorizationValues)
    {
        string authHeader = authorizationValues.Count > 0 ? (authorizationValues[0] ?? string.Empty) : string.Empty;

        ReadOnlySpan<char> span = authHeader.AsSpan();
        int spaceIndex = span.IndexOf(' ');

        // If you want to be stricter, verify "Bearer" prefix, but keeping your behavior.
        string token = spaceIndex >= 0
            ? span.Slice(spaceIndex + 1)
                  .ToString()
            : string.Empty;

        // Avoid an async state machine by returning a continuation task.
        // (Assumes _jwtUtil.GetPrincipal returns Task/ValueTask-like; if it's ValueTask, this still works via AsTask in your util.)
        return BuildTicketFromPrincipalAsync(token);

        async Task<AuthenticateResult> BuildTicketFromPrincipalAsync(string t)
        {
            ClaimsPrincipal? principal = await _jwtUtil.GetPrincipal(t);
            if (principal is null)
                return AuthenticateResult.Fail("The supplied token did not produce a claims principal");

            var ticket = new AuthenticationTicket(principal, Scheme.Name);
            return AuthenticateResult.Success(ticket);
        }
    }
}
