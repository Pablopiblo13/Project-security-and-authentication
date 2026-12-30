using Microsoft.AspNetCore.Http;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddOpenApi();

var app = builder.Build();

app.MapOpenApi();
app.UseStaticFiles();

var connectionString = builder.Configuration.GetConnectionString("SafeVault")
    ?? "Data Source=safevault.db";
var userStore = new SqliteUserStore(connectionString);
var authService = new AuthService(userStore);

var seedAdminUsername = builder.Configuration["SafeVault:SeedAdminUsername"];
var seedAdminPassword = builder.Configuration["SafeVault:SeedAdminPassword"];
if (!string.IsNullOrWhiteSpace(seedAdminUsername) &&
    !string.IsNullOrWhiteSpace(seedAdminPassword))
{
    if (userStore.GetByUsername(seedAdminUsername) is null)
    {
        userStore.CreateUser(
            seedAdminUsername,
            $"{seedAdminUsername}@safevault.local",
            BCrypt.Net.BCrypt.HashPassword(seedAdminPassword),
            UserRole.Admin);
    }
}

app.MapGet("/health", () => Results.Ok(new { status = "ok" }));

app.MapPost("/submit", (SubmitRequest request) =>
{
    if (!InputValidation.TryValidateUsername(request.Username, out var username))
    {
        return Results.BadRequest(new { error = "Invalid username." });
    }

    if (!InputValidation.TryValidateEmail(request.Email, out var email))
    {
        return Results.BadRequest(new { error = "Invalid email." });
    }

    userStore.CreateUser(username, email, null, UserRole.User);
    return Results.Ok(new { message = "Submission stored safely." });
});

app.MapPost("/register", (RegisterRequest request) =>
{
    if (!InputValidation.TryValidateUsername(request.Username, out var username))
    {
        return Results.BadRequest(new { error = "Invalid username." });
    }

    if (!InputValidation.TryValidateEmail(request.Email, out var email))
    {
        return Results.BadRequest(new { error = "Invalid email." });
    }

    if (!InputValidation.IsValidPassword(request.Password))
    {
        return Results.BadRequest(new
        {
            error = "Password must be at least 12 characters and include uppercase, lowercase, digit, and symbol."
        });
    }

    userStore.CreateUser(
        username,
        email,
        BCrypt.Net.BCrypt.HashPassword(request.Password),
        UserRole.User);
    return Results.Ok(new { message = "User registered." });
});

app.MapPost("/login", (LoginRequest request) =>
{
    var token = authService.Login(request.Username, request.Password);
    return token is null
        ? Results.Unauthorized()
        : Results.Ok(new { token });
});

app.MapGet("/admin", (HttpRequest request) =>
{
    var token = GetBearerToken(request);
    return token is not null && authService.Authorize(token, UserRole.Admin)
        ? Results.Ok(new { message = "Admin access granted." })
        : Results.Forbid();
});

app.Run();

static string? GetBearerToken(HttpRequest request)
{
    const string prefix = "Bearer ";
    var authorization = request.Headers.Authorization.ToString();
    return authorization.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
        ? authorization[prefix.Length..]
        : null;
}

public sealed record SubmitRequest(string Username, string Email);
public sealed record RegisterRequest(string Username, string Email, string Password);
public sealed record LoginRequest(string Username, string Password);
