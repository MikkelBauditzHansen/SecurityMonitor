using Microsoft.Data.SqlClient;
using SecurityMonitor.Models;
using System.Data;

namespace SecurityMonitor.Repo
{
    public class SecurityLogRepo : ISecurityLogRepo
    {
        private readonly string _connectionString;

        public SecurityLogRepo(IConfiguration configuration)
        {
            _connectionString = configuration
                .GetConnectionString("DefaultConnection")
                ?? throw new InvalidOperationException(
                    "Connection string not found.");
        }

        public void CreateLog(SecurityLog log)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                INSERT INTO SecurityLog
                (
                    Timestamp,
                    EventType,
                    Severity,
                    AccountID,
                    Username,
                    IPAddress,
                    RequestPath,
                    HttpMethod,
                    UserAgent,
                    CorrelationID,
                    Message
                )
                VALUES
                (
                    @Timestamp,
                    @EventType,
                    @Severity,
                    @AccountID,
                    @Username,
                    @IPAddress,
                    @RequestPath,
                    @HttpMethod,
                    @UserAgent,
                    @CorrelationID,
                    @Message
                )";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@Timestamp", SqlDbType.DateTime2)
                .Value = log.Timestamp;

            command.Parameters.Add(
                "@EventType", SqlDbType.NVarChar, 50)
                .Value = log.EventType.ToString();

            command.Parameters.Add(
                "@Severity", SqlDbType.NVarChar, 20)
                .Value = log.Severity.ToString();

            command.Parameters.Add(
                "@AccountID", SqlDbType.Int)
                .Value = (object?)log.AccountID ?? DBNull.Value;

            command.Parameters.Add(
                "@Username", SqlDbType.NVarChar, 50)
                .Value = (object?)log.Username ?? DBNull.Value;

            command.Parameters.Add(
                "@IPAddress", SqlDbType.NVarChar, 45)
                .Value = (object?)log.IPAddress ?? DBNull.Value;

            command.Parameters.Add(
                "@RequestPath", SqlDbType.NVarChar, 2048)
                .Value = log.RequestPath;

            command.Parameters.Add(
                "@HttpMethod", SqlDbType.NVarChar, 10)
                .Value = log.HttpMethod;

            command.Parameters.Add(
                "@UserAgent", SqlDbType.NVarChar, 512)
                .Value = (object?)log.UserAgent ?? DBNull.Value;

            command.Parameters.Add(
                "@CorrelationID", SqlDbType.NVarChar, 128)
                .Value = log.CorrelationID;

            command.Parameters.Add(
                "@Message", SqlDbType.NVarChar, 500)
                .Value = log.Message;

            command.ExecuteNonQuery();
        }

        public List<SecurityLog> GetRecentLogs(int count = 100)
        {
            count = Math.Clamp(count, 1, 1000);

            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                SELECT TOP (@Count) *
                FROM SecurityLog
                ORDER BY Timestamp DESC, SecurityLogID DESC";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@Count", SqlDbType.Int)
                .Value = count;

            return ReadLogs(command);
        }

        public List<SecurityLog> GetLogsByEventType(
            SecurityEventType eventType)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                SELECT TOP (1000) *
                FROM SecurityLog
                WHERE EventType = @EventType
                ORDER BY Timestamp DESC, SecurityLogID DESC";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@EventType", SqlDbType.NVarChar, 50)
                .Value = eventType.ToString();

            return ReadLogs(command);
        }

        public List<SecurityLog> GetLogsByTimeRange(
            DateTime from,
            DateTime to)
        {
            if (from >= to)
            {
                throw new ArgumentException(
                    "From must be earlier than To.");
            }

            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                SELECT TOP (1000) *
                FROM SecurityLog
                WHERE Timestamp >= @From
                    AND Timestamp < @To
                ORDER BY Timestamp DESC, SecurityLogID DESC";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@From", SqlDbType.DateTime2)
                .Value = from;

            command.Parameters.Add(
                "@To", SqlDbType.DateTime2)
                .Value = to;

            return ReadLogs(command);
        }

        public List<SecurityLog> GetLogsByUsername(
            string username)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                SELECT TOP (1000) *
                FROM SecurityLog
                WHERE Username = @Username
                ORDER BY Timestamp DESC, SecurityLogID DESC";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@Username", SqlDbType.NVarChar, 50)
                .Value = username;

            return ReadLogs(command);
        }

        private List<SecurityLog> ReadLogs(SqlCommand command)
        {
            List<SecurityLog> logs = new();

            using SqlDataReader reader =
                command.ExecuteReader();

            while (reader.Read())
            {
                logs.Add(MapSecurityLog(reader));
            }

            return logs;
        }

        private SecurityLog MapSecurityLog(
            SqlDataReader reader)
        {
            return new SecurityLog
            {
                SecurityLogID = reader.GetInt32(
                    reader.GetOrdinal("SecurityLogID")),

                Timestamp = DateTime.SpecifyKind(
                    reader.GetDateTime(
                        reader.GetOrdinal("Timestamp")),
                    DateTimeKind.Utc),

                EventType = Enum.Parse<SecurityEventType>(
                    reader.GetString(
                        reader.GetOrdinal("EventType"))),

                Severity = Enum.Parse<SecuritySeverity>(
                    reader.GetString(
                        reader.GetOrdinal("Severity"))),

                AccountID = reader.IsDBNull(
                    reader.GetOrdinal("AccountID"))
                    ? null
                    : reader.GetInt32(
                        reader.GetOrdinal("AccountID")),

                Username = reader.IsDBNull(
                    reader.GetOrdinal("Username"))
                    ? null
                    : reader.GetString(
                        reader.GetOrdinal("Username")),

                IPAddress = reader.IsDBNull(
                    reader.GetOrdinal("IPAddress"))
                    ? null
                    : reader.GetString(
                        reader.GetOrdinal("IPAddress")),

                RequestPath = reader.GetString(
                    reader.GetOrdinal("RequestPath")),

                HttpMethod = reader.GetString(
                    reader.GetOrdinal("HttpMethod")),

                UserAgent = reader.IsDBNull(
                    reader.GetOrdinal("UserAgent"))
                    ? null
                    : reader.GetString(
                        reader.GetOrdinal("UserAgent")),

                CorrelationID = reader.GetString(
                    reader.GetOrdinal("CorrelationID")),

                Message = reader.GetString(
                    reader.GetOrdinal("Message"))
            };
        }

        public List<SecurityLog> GetFilteredLogs(
            SecurityEventType? eventType = null,
            string? username = null,
            int count = 100)
        {
            count = Math.Clamp(count, 1, 1000);

            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                SELECT TOP (@Count) *
                FROM SecurityLog
                WHERE
                    (@EventType IS NULL OR EventType = @EventType)
                    AND
                    (@Username IS NULL OR Username = @Username)
                ORDER BY Timestamp DESC, SecurityLogID DESC";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@Count", SqlDbType.Int)
                .Value = count;

            command.Parameters.Add(
                "@EventType", SqlDbType.NVarChar, 50)
                .Value = (object?)eventType?.ToString()
                    ?? DBNull.Value;

            command.Parameters.Add(
                "@Username", SqlDbType.NVarChar, 50)
                .Value = (object?)username
                    ?? DBNull.Value;

            return ReadLogs(command);
        }

        public SecurityStatistics GetStatistics()
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                SELECT
                    COUNT(*) AS TotalEvents,

                    COUNT(CASE
                        WHEN EventType = 'LoginSuccess'
                        THEN 1
                    END) AS SuccessfulLogins,

                    COUNT(CASE
                        WHEN EventType = 'LoginFailed'
                        THEN 1
                    END) AS FailedLogins,

                    COUNT(CASE
                        WHEN EventType = 'Logout'
                        THEN 1
                    END) AS Logouts,

                    COUNT(CASE
                        WHEN EventType = 'AuthenticationRequired'
                        THEN 1
                    END) AS AuthenticationRequired,

                    COUNT(CASE
                        WHEN EventType = 'AccessDenied'
                        THEN 1
                    END) AS AccessDenied

                FROM SecurityLog";

            using SqlCommand command =
                new SqlCommand(query, connection);

            using SqlDataReader reader =
                command.ExecuteReader();

            if (reader.Read())
            {
                return new SecurityStatistics
                {
                    TotalEvents = reader.GetInt32(
                        reader.GetOrdinal("TotalEvents")),

                    SuccessfulLogins = reader.GetInt32(
                        reader.GetOrdinal("SuccessfulLogins")),

                    FailedLogins = reader.GetInt32(
                        reader.GetOrdinal("FailedLogins")),

                    Logouts = reader.GetInt32(
                        reader.GetOrdinal("Logouts")),

                    AuthenticationRequired = reader.GetInt32(
                        reader.GetOrdinal("AuthenticationRequired")),

                    AccessDenied = reader.GetInt32(
                        reader.GetOrdinal("AccessDenied"))
                };
            }

            return new SecurityStatistics();
        }

        public List<DailySecurityActivity> GetDailyActivity(
            DateTime from,
            DateTime to)
        {
            if (from >= to)
            {
                throw new ArgumentException(
                    "From must be earlier than To.");
            }

            List<DailySecurityActivity> activity = new();

            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                SELECT
                    CAST(Timestamp AS DATE) AS ActivityDate,
                    COUNT(*) AS EventCount
                FROM SecurityLog
                WHERE Timestamp >= @From
                    AND Timestamp < @To
                GROUP BY CAST(Timestamp AS DATE)
                ORDER BY ActivityDate ASC";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@From", SqlDbType.DateTime2)
                .Value = from;

            command.Parameters.Add(
                "@To", SqlDbType.DateTime2)
                .Value = to;

            using SqlDataReader reader =
                command.ExecuteReader();

            while (reader.Read())
            {
                activity.Add(new DailySecurityActivity
                {
                    Date = DateTime.SpecifyKind(
                        reader.GetDateTime(
                            reader.GetOrdinal("ActivityDate")),
                        DateTimeKind.Utc),

                    EventCount = reader.GetInt32(
                        reader.GetOrdinal("EventCount"))
                });
            }

            return activity;
        }
        public List<SecurityEventGroup> GetFailedLoginsByUsername(
            DateTime from,
            DateTime to,
            int threshold)
        {
            ValidateDetectionParameters(from, to, threshold);

            List<SecurityEventGroup> groups = new();

            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                SELECT
                    Username,
                    COUNT(*) AS EventCount,
                    MIN(Timestamp) AS FirstEventAt,
                    MAX(Timestamp) AS LastEventAt
                FROM SecurityLog
                WHERE EventType = 'LoginFailed'
                    AND Timestamp >= @From
                    AND Timestamp < @To
                    AND Username IS NOT NULL
                    AND LTRIM(RTRIM(Username)) <> ''
                GROUP BY Username
                HAVING COUNT(*) >= @Threshold
                ORDER BY EventCount DESC";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@From", SqlDbType.DateTime2).Value = from;

            command.Parameters.Add(
                "@To", SqlDbType.DateTime2).Value = to;

            command.Parameters.Add(
                "@Threshold", SqlDbType.Int).Value = threshold;

            using SqlDataReader reader = command.ExecuteReader();

            while (reader.Read())
            {
                SecurityEventGroup group = new SecurityEventGroup
                {
                    Username = reader.GetString(
                        reader.GetOrdinal("Username")),

                    EventCount = reader.GetInt32(
                        reader.GetOrdinal("EventCount")),

                    FirstEventAt = DateTime.SpecifyKind(
                        reader.GetDateTime(
                            reader.GetOrdinal("FirstEventAt")),
                        DateTimeKind.Utc),

                    LastEventAt = DateTime.SpecifyKind(
                        reader.GetDateTime(
                            reader.GetOrdinal("LastEventAt")),
                        DateTimeKind.Utc)
                };

                groups.Add(group);
            }

            return groups;
        }
        public List<SecurityEventGroup> GetFailedLoginsByIPAddress(
            DateTime from,
            DateTime to,
            int threshold)
        {
            ValidateDetectionParameters(from, to, threshold);

            List<SecurityEventGroup> groups = new();

            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                SELECT
                    IPAddress,
                    COUNT(*) AS EventCount,
                    COUNT(DISTINCT Username) AS DistinctUsernameCount,
                    MIN(Timestamp) AS FirstEventAt,
                    MAX(Timestamp) AS LastEventAt
                FROM SecurityLog
                WHERE EventType = 'LoginFailed'
                    AND Timestamp >= @From
                    AND Timestamp < @To
                    AND IPAddress IS NOT NULL
                    AND LTRIM(RTRIM(IPAddress)) <> ''
                    AND Username IS NOT NULL
                    AND LTRIM(RTRIM(Username)) <> ''
                GROUP BY IPAddress
                HAVING COUNT(DISTINCT Username) >= @Threshold
                ORDER BY DistinctUsernameCount DESC";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@From", SqlDbType.DateTime2).Value = from;

            command.Parameters.Add(
                "@To", SqlDbType.DateTime2).Value = to;

            command.Parameters.Add(
                "@Threshold", SqlDbType.Int).Value = threshold;

            using SqlDataReader reader = command.ExecuteReader();

            while (reader.Read())
            {
                SecurityEventGroup group = new SecurityEventGroup
                {
                    IPAddress = reader.GetString(
                        reader.GetOrdinal("IPAddress")),

                    EventCount = reader.GetInt32(
                        reader.GetOrdinal("EventCount")),

                    DistinctUsernameCount = reader.GetInt32(
                        reader.GetOrdinal("DistinctUsernameCount")),

                    FirstEventAt = DateTime.SpecifyKind(
                        reader.GetDateTime(
                            reader.GetOrdinal("FirstEventAt")),
                        DateTimeKind.Utc),

                    LastEventAt = DateTime.SpecifyKind(
                        reader.GetDateTime(
                            reader.GetOrdinal("LastEventAt")),
                        DateTimeKind.Utc)
                };

                groups.Add(group);
            }

            return groups;
        }
        public List<SecurityEventGroup> GetAccessDeniedByAccount(
            DateTime from,
            DateTime to,
            int threshold)
        {
            ValidateDetectionParameters(from, to, threshold);

            List<SecurityEventGroup> groups = new();

            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                SELECT
                    AccountID,
                    COUNT(*) AS EventCount,
                    MIN(Timestamp) AS FirstEventAt,
                    MAX(Timestamp) AS LastEventAt
                FROM SecurityLog
                WHERE EventType = 'AccessDenied'
                    AND Timestamp >= @From
                    AND Timestamp < @To
                    AND AccountID IS NOT NULL
                GROUP BY AccountID
                HAVING COUNT(*) >= @Threshold
                ORDER BY EventCount DESC";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@From", SqlDbType.DateTime2).Value = from;

            command.Parameters.Add(
                "@To", SqlDbType.DateTime2).Value = to;

            command.Parameters.Add(
                "@Threshold", SqlDbType.Int).Value = threshold;

            using SqlDataReader reader = command.ExecuteReader();

            while (reader.Read())
            {
                SecurityEventGroup group = new SecurityEventGroup
                {
                    AccountID = reader.GetInt32(
                        reader.GetOrdinal("AccountID")),

                    EventCount = reader.GetInt32(
                        reader.GetOrdinal("EventCount")),

                    FirstEventAt = DateTime.SpecifyKind(
                        reader.GetDateTime(
                            reader.GetOrdinal("FirstEventAt")),
                        DateTimeKind.Utc),

                    LastEventAt = DateTime.SpecifyKind(
                        reader.GetDateTime(
                            reader.GetOrdinal("LastEventAt")),
                        DateTimeKind.Utc)
                };

                groups.Add(group);
            }

            return groups;
        }
        private static void ValidateDetectionParameters(
            DateTime from,
            DateTime to,
            int threshold)
        {
            if (from.Kind != DateTimeKind.Utc ||
                to.Kind != DateTimeKind.Utc)
            {
                throw new ArgumentException(
                    "Timestamps must be in UTC.");
            }

            if (from >= to)
            {
                throw new ArgumentException(
                    "The start time must be before the end time.");
            }

            if (threshold <= 0)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(threshold),
                    "Threshold must be greater than zero.");
            }
        }
    }
}