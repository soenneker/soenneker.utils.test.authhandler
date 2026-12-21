using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using System.Linq;
using System.Security.Claims;
using Soenneker.Tests.HostedUnit;

namespace Soenneker.Utils.Test.AuthHandler.Tests;

[ClassDataSource<Host>(Shared = SharedType.PerTestSession)]
public class TestAuthHandlerTests : HostedUnitTest
{
    public TestAuthHandlerTests(Host host) : base(host)
    {
    }

    [Test]
    public async System.Threading.Tasks.Task Header_claims_belong_to_the_identity_and_preserve_role_order()
    {
        var services = new ServiceCollection();
        services.AddOptions();
        await using var provider = services.BuildServiceProvider();
        var options = provider.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<AuthenticationSchemeOptions>>();
        var handler = new TestAuthHandler(null!, options, Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance,
            System.Text.Encodings.Web.UrlEncoder.Default);
        var context = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        context.Request.Headers["AuthorizationUserId"] = "user";
        context.Request.Headers["AuthorizationEmail"] = "test@example.invalid";
        context.Request.Headers["AuthorizationRoles"] = new Microsoft.Extensions.Primitives.StringValues(["Admin", "Author", " Viewer, ,Manager "]);
        await handler.InitializeAsync(new AuthenticationScheme("test", null, typeof(TestAuthHandler)), context);
        AuthenticateResult result = await handler.AuthenticateAsync();
        var identity = (ClaimsIdentity)result.Principal!.Identity!;
        if (!identity.IsAuthenticated || identity.FindFirst(ClaimTypes.Email)?.Value != "test@example.invalid" ||
            !identity.FindAll(ClaimTypes.Role).Select(c => c.Value).SequenceEqual(["Admin", "Author", "Viewer", "Manager"]) ||
            identity.Claims.Any(c => !ReferenceEquals(c.Subject, identity)))
            throw new System.InvalidOperationException("Unexpected claims.");
    }
}
