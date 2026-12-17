using Microsoft.Data.SqlClient;
using SecurityMonitor.Models;
using System.Data;

namespace SecurityMonitor.Repo
{
    public class AccountRepo : IAccountRepo
    {
        private readonly string _connectionString;

        public AccountRepo(IConfiguration configuration)
        {
            _connectionString = configuration
                .GetConnectionString("DefaultConnection")
                ?? throw new InvalidOperationException(
                    "Connection string not found.");
        }

        public Account? GetAccountById(int id)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"SELECT *
                             FROM Account
                             WHERE AccountID = @AccountID";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@AccountID", SqlDbType.Int).Value = id;

            using SqlDataReader reader =
                command.ExecuteReader();

            if (reader.Read())
            {
                return MapAccount(reader);
            }

            return null;
        }

        public Account? GetAccountByUsername(string username)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"SELECT *
                             FROM Account
                             WHERE Username = @Username";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@Username", SqlDbType.NVarChar, 50)
                .Value = username;

            using SqlDataReader reader =
                command.ExecuteReader();

            if (reader.Read())
            {
                return MapAccount(reader);
            }

            return null;
        }

        public Account? GetAccountByEmail(string email)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"SELECT *
                             FROM Account
                             WHERE Email = @Email";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@Email", SqlDbType.NVarChar, 254)
                .Value = email;

            using SqlDataReader reader =
                command.ExecuteReader();

            if (reader.Read())
            {
                return MapAccount(reader);
            }

            return null;
        }

        public void CreateAccount(Account account)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"INSERT INTO Account
                             (Username, Email, PasswordHash, Role)
                             VALUES
                             (@Username, @Email, @PasswordHash, @Role)";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@Username", SqlDbType.NVarChar, 50)
                .Value = account.Username;

            command.Parameters.Add(
                "@Email", SqlDbType.NVarChar, 254)
                .Value = account.Email;

            command.Parameters.Add(
                "@PasswordHash", SqlDbType.NVarChar, 512)
                .Value = account.PasswordHash;

            command.Parameters.Add(
                "@Role", SqlDbType.NVarChar, 20)
                .Value = account.Role;

            command.ExecuteNonQuery();
        }

        private Account MapAccount(SqlDataReader reader)
        {
            return new Account
            {
                AccountID = reader.GetInt32(
                    reader.GetOrdinal("AccountID")),

                Username = reader.GetString(
                    reader.GetOrdinal("Username")),

                Email = reader.GetString(
                    reader.GetOrdinal("Email")),

                PasswordHash = reader.GetString(
                    reader.GetOrdinal("PasswordHash")),

                Role = reader.GetString(
                    reader.GetOrdinal("Role")),

                CreatedAt = DateTime.SpecifyKind(
                    reader.GetDateTime(
                        reader.GetOrdinal("CreatedAt")),
                    DateTimeKind.Utc)
            };
        }
    }
}