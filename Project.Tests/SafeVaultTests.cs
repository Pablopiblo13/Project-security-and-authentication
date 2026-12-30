namespace Project.Tests;

public sealed class SafeVaultTests
{
    [Theory]
    [InlineData("admin' OR 1=1 --")]
    [InlineData("<script>alert('xss')</script>")]
    [InlineData("user; DROP TABLE Users;")]
    public void Username_validation_rejects_attack_payloads(string payload)
    {
        Assert.False(global::InputValidation.TryValidateUsername(payload, out _));
    }

    [Fact]
    public void Html_encoding_neutralizes_script_content()
    {
        var encoded = global::InputValidation.EncodeForHtml("<script>alert('xss')</script>");

        Assert.Contains("&lt;script&gt;", encoded);
        Assert.DoesNotContain("<script>", encoded);
    }

    [Fact]
    public void Parameterized_lookup_does_not_turn_injection_into_query()
    {
        var databasePath = Path.GetTempFileName();
        try
        {
            var store = new global::SqliteUserStore($"Data Source={databasePath}");
            store.CreateUser("admin", "admin@example.com", null, global::UserRole.Admin);

            var result = store.GetByUsername("admin' OR 1=1 --");

            Assert.Null(result);
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    [Fact]
    public void Authentication_accepts_correct_password_and_rejects_wrong_password()
    {
        var databasePath = Path.GetTempFileName();
        try
        {
            var store = new global::SqliteUserStore($"Data Source={databasePath}");
            store.CreateUser(
                "alice",
                "alice@example.com",
                BCrypt.Net.BCrypt.HashPassword("SafeVault!12345"),
                global::UserRole.User);
            var auth = new global::AuthService(store);

            Assert.NotNull(auth.Login("alice", "SafeVault!12345"));
            Assert.Null(auth.Login("alice", "WrongPassword!123"));
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    [Fact]
    public void Rbac_denies_user_from_admin_action()
    {
        var databasePath = Path.GetTempFileName();
        try
        {
            var store = new global::SqliteUserStore($"Data Source={databasePath}");
            store.CreateUser(
                "alice",
                "alice@example.com",
                BCrypt.Net.BCrypt.HashPassword("SafeVault!12345"),
                global::UserRole.User);
            var auth = new global::AuthService(store);
            var token = auth.Login("alice", "SafeVault!12345");

            Assert.NotNull(token);
            Assert.False(auth.Authorize(token!, global::UserRole.Admin));
        }
        finally
        {
            File.Delete(databasePath);
        }
    }

    [Fact]
    public void Rbac_allows_admin_from_admin_action()
    {
        var databasePath = Path.GetTempFileName();
        try
        {
            var store = new global::SqliteUserStore($"Data Source={databasePath}");
            store.CreateUser(
                "root",
                "root@example.com",
                BCrypt.Net.BCrypt.HashPassword("SafeVault!12345"),
                global::UserRole.Admin);
            var auth = new global::AuthService(store);
            var token = auth.Login("root", "SafeVault!12345");

            Assert.NotNull(token);
            Assert.True(auth.Authorize(token!, global::UserRole.Admin));
        }
        finally
        {
            File.Delete(databasePath);
        }
    }
}
