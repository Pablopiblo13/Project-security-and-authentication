using System.Collections.Concurrent;
using System.Net.Mail;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;

public enum UserRole
{
    User,
    Admin
}

public sealed record User(
    long Id,
    string Username,
    string Email,
    string? PasswordHash,
    UserRole Role);

public static class InputValidation
{
    private static readonly Regex UsernamePattern =
        new(@"^[A-Za-z0-9_.-]{3,50}$", RegexOptions.CultureInvariant);

    public static bool TryValidateUsername(string? input, out string value)
    {
        value = input?.Trim() ?? string.Empty;
        return UsernamePattern.IsMatch(value);
    }

    public static bool TryValidateEmail(string? input, out string value)
    {
        value = input?.Trim() ?? string.Empty;
        if (!MailAddress.TryCreate(value, out var address))
        {
            return false;
        }

        return string.Equals(address.Address, value, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsValidPassword(string? password)
    {
        return password is { Length: >= 12 } &&
               password.Any(char.IsUpper) &&
               password.Any(char.IsLower) &&
               password.Any(char.IsDigit) &&
               password.Any(ch => !char.IsLetterOrDigit(ch));
    }

    public static string EncodeForHtml(string input)
    {
        return HtmlEncoder.Default.Encode(input);
    }
}

public sealed class SqliteUserStore
{
    private readonly string connectionString;

    public SqliteUserStore(string connectionString)
    {
        this.connectionString = connectionString;
        using var connection = OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            CREATE TABLE IF NOT EXISTS Users (
                UserID INTEGER PRIMARY KEY AUTOINCREMENT,
                Username TEXT NOT NULL UNIQUE,
                Email TEXT NOT NULL,
                PasswordHash TEXT NULL,
                Role TEXT NOT NULL
            );
            """;
        command.ExecuteNonQuery();
    }

    public void CreateUser(
        string username,
        string email,
        string? passwordHash,
        UserRole role)
    {
        using var connection = OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            INSERT INTO Users (Username, Email, PasswordHash, Role)
            VALUES (@username, @email, @passwordHash, @role);
            """;
        command.Parameters.AddWithValue("@username", username);
        command.Parameters.AddWithValue("@email", email);
        command.Parameters.AddWithValue("@passwordHash", passwordHash ?? (object)DBNull.Value);
        command.Parameters.AddWithValue("@role", role.ToString());
        command.ExecuteNonQuery();
    }

    public User? GetByUsername(string username)
    {
        using var connection = OpenConnection();
        using var command = connection.CreateCommand();
        command.CommandText =
            """
            SELECT UserID, Username, Email, PasswordHash, Role
            FROM Users
            WHERE Username = @username;
            """;
        command.Parameters.AddWithValue("@username", username);
        using var reader = command.ExecuteReader();
        if (!reader.Read())
        {
            return null;
        }

        return new User(
            reader.GetInt64(0),
            reader.GetString(1),
            reader.GetString(2),
            reader.IsDBNull(3) ? null : reader.GetString(3),
            Enum.Parse<UserRole>(reader.GetString(4)));
    }

    private SqliteConnection OpenConnection()
    {
        var connection = new SqliteConnection(connectionString);
        connection.Open();
        return connection;
    }
}

public sealed class AuthService
{
    private readonly SqliteUserStore userStore;
    private readonly ConcurrentDictionary<string, User> activeTokens = new();

    public AuthService(SqliteUserStore userStore)
    {
        this.userStore = userStore;
    }

    public string? Login(string username, string password)
    {
        var user = userStore.GetByUsername(username);
        if (user is null ||
            user.PasswordHash is null ||
            !BCrypt.Net.BCrypt.Verify(password, user.PasswordHash))
        {
            return null;
        }

        var token = Guid.NewGuid().ToString("N");
        activeTokens[token] = user;
        return token;
    }

    public bool Authorize(string token, UserRole requiredRole)
    {
        return activeTokens.TryGetValue(token, out var user) &&
               user.Role == requiredRole;
    }

    public void Logout(string token)
    {
        activeTokens.TryRemove(token, out _);
    }
}
