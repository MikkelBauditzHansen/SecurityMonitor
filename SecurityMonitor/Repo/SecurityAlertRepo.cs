using Microsoft.Data.SqlClient;
using SecurityMonitor.Models;
using System.Data;

namespace SecurityMonitor.Repo
{
    public class SecurityAlertRepo : ISecurityAlertRepo
    {
        private readonly string _connectionString;

        public SecurityAlertRepo(
            IConfiguration configuration)
        {
            _connectionString = configuration
                .GetConnectionString("DefaultConnection")
                ?? throw new InvalidOperationException(
                    "Connection string not found.");
        }
        public int CreateAlert(SecurityAlert alert)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            return CreateAlert(alert, connection, null);
        }

        private int CreateAlert(
            SecurityAlert alert,
            SqlConnection connection,
            SqlTransaction? transaction)
        {

            string query = @"
        INSERT INTO SecurityAlert
        (
            RuleType,
            RuleName,
            Severity,
            Status,
            CreatedAt,
            FirstEventAt,
            LastEventAt,
            LastDetectedAt,
            EventCount,
            DistinctUsernameCount,
            Threshold,
            TimeWindowMinutes,
            AccountID,
            Username,
            IPAddress,
            Message,
            DeduplicationKey,
            DetectionCount
        )
        OUTPUT INSERTED.SecurityAlertID
        VALUES
        (
            @RuleType,
            @RuleName,
            @Severity,
            @Status,
            @CreatedAt,
            @FirstEventAt,
            @LastEventAt,
            @LastDetectedAt,
            @EventCount,
            @DistinctUsernameCount,
            @Threshold,
            @TimeWindowMinutes,
            @AccountID,
            @Username,
            @IPAddress,
            @Message,
            @DeduplicationKey,
            @DetectionCount
        );";

            using SqlCommand command =
                new SqlCommand(query, connection, transaction);

            command.Parameters.Add(
                "@RuleType", SqlDbType.NVarChar, 50)
                .Value = alert.RuleType.ToString();

            command.Parameters.Add(
                "@RuleName", SqlDbType.NVarChar, 100)
                .Value = alert.RuleName;

            command.Parameters.Add(
                "@Severity", SqlDbType.NVarChar, 20)
                .Value = alert.Severity.ToString();

            command.Parameters.Add(
                "@Status", SqlDbType.NVarChar, 20)
                .Value = alert.Status.ToString();

            command.Parameters.Add(
                "@CreatedAt", SqlDbType.DateTime2)
                .Value = alert.CreatedAt;

            command.Parameters.Add(
                "@FirstEventAt", SqlDbType.DateTime2)
                .Value = alert.FirstEventAt;

            command.Parameters.Add(
                "@LastEventAt", SqlDbType.DateTime2)
                .Value = alert.LastEventAt;

            command.Parameters.Add(
                "@LastDetectedAt", SqlDbType.DateTime2)
                .Value = alert.LastDetectedAt;

            command.Parameters.Add(
                "@EventCount", SqlDbType.Int)
                .Value = alert.EventCount;

            command.Parameters.Add(
                "@DistinctUsernameCount", SqlDbType.Int)
                .Value = (object?)alert.DistinctUsernameCount
                    ?? DBNull.Value;

            command.Parameters.Add(
                "@Threshold", SqlDbType.Int)
                .Value = alert.Threshold;

            command.Parameters.Add(
                "@TimeWindowMinutes", SqlDbType.Int)
                .Value = alert.TimeWindowMinutes;

            command.Parameters.Add(
                "@AccountID", SqlDbType.Int)
                .Value = (object?)alert.AccountID
                    ?? DBNull.Value;

            command.Parameters.Add(
                "@Username", SqlDbType.NVarChar, 50)
                .Value = (object?)alert.Username
                    ?? DBNull.Value;

            command.Parameters.Add(
                "@IPAddress", SqlDbType.NVarChar, 45)
                .Value = (object?)alert.IPAddress
                    ?? DBNull.Value;

            command.Parameters.Add(
                "@Message", SqlDbType.NVarChar, 500)
                .Value = alert.Message;

            command.Parameters.Add(
                "@DeduplicationKey", SqlDbType.NVarChar, 200)
                .Value = alert.DeduplicationKey;

            command.Parameters.Add(
                "@DetectionCount", SqlDbType.Int)
                .Value = alert.DetectionCount;

            return (int)command.ExecuteScalar()!;
        }
        private SecurityAlert MapSecurityAlert(
    SqlDataReader reader)
        {
            return new SecurityAlert
            {
                SecurityAlertID = reader.GetInt32(
                    reader.GetOrdinal("SecurityAlertID")),

                RuleType = Enum.Parse<DetectionRuleType>(
                    reader.GetString(
                        reader.GetOrdinal("RuleType"))),

                RuleName = reader.GetString(
                    reader.GetOrdinal("RuleName")),

                Severity = Enum.Parse<SecuritySeverity>(
                    reader.GetString(
                        reader.GetOrdinal("Severity"))),

                Status = Enum.Parse<AlertStatus>(
                    reader.GetString(
                        reader.GetOrdinal("Status"))),

                CreatedAt = ReadUtcDateTime(
                    reader, "CreatedAt"),

                FirstEventAt = ReadUtcDateTime(
                    reader, "FirstEventAt"),

                LastEventAt = ReadUtcDateTime(
                    reader, "LastEventAt"),

                LastDetectedAt = ReadUtcDateTime(
                    reader, "LastDetectedAt"),

                EventCount = reader.GetInt32(
                    reader.GetOrdinal("EventCount")),

                DistinctUsernameCount = ReadNullableInt(
                    reader, "DistinctUsernameCount"),

                Threshold = reader.GetInt32(
                    reader.GetOrdinal("Threshold")),

                TimeWindowMinutes = reader.GetInt32(
                    reader.GetOrdinal("TimeWindowMinutes")),

                AccountID = ReadNullableInt(
                    reader, "AccountID"),

                Username = ReadNullableString(
                    reader, "Username"),

                IPAddress = ReadNullableString(
                    reader, "IPAddress"),

                Message = reader.GetString(
                    reader.GetOrdinal("Message")),

                DeduplicationKey = reader.GetString(
                    reader.GetOrdinal("DeduplicationKey")),

                DetectionCount = reader.GetInt32(
                    reader.GetOrdinal("DetectionCount")),

                ReviewedByAccountID = ReadNullableInt(
                    reader, "ReviewedByAccountID"),

                ReviewedAt = reader.IsDBNull(
                    reader.GetOrdinal("ReviewedAt"))
                    ? null
                    : ReadUtcDateTime(reader, "ReviewedAt"),

                ResolutionNote = ReadNullableString(
                    reader, "ResolutionNote")
            };
        }
        private static int? ReadNullableInt(
            SqlDataReader reader,
            string columnName)
        {
            int ordinal = reader.GetOrdinal(columnName);

            return reader.IsDBNull(ordinal)
                ? null
                : reader.GetInt32(ordinal);
        }

        private static string? ReadNullableString(
            SqlDataReader reader,
            string columnName)
        {
            int ordinal = reader.GetOrdinal(columnName);

            return reader.IsDBNull(ordinal)
                ? null
                : reader.GetString(ordinal);
        }

        private static DateTime ReadUtcDateTime(
            SqlDataReader reader,
            string columnName)
        {
            DateTime value = reader.GetDateTime(
                reader.GetOrdinal(columnName));

            return DateTime.SpecifyKind(
                value,
                DateTimeKind.Utc);
        }
        private List<SecurityAlert> ReadAlerts(SqlCommand command)
        {
            List<SecurityAlert> alerts = new();

            using SqlDataReader reader =
                command.ExecuteReader();

            while (reader.Read())
            {
                alerts.Add(MapSecurityAlert(reader));
            }

            return alerts;
        }
        public SecurityAlert? GetAlertById(int id)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
        SELECT *
        FROM SecurityAlert
        WHERE SecurityAlertID = @SecurityAlertID;";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@SecurityAlertID", SqlDbType.Int)
                .Value = id;

            using SqlDataReader reader =
                command.ExecuteReader();

            if (reader.Read())
            {
                return MapSecurityAlert(reader);
            }

            return null;
        }
        public List<SecurityAlert> GetRecentAlerts(int count = 100)
        {
            return GetFilteredAlerts(count: count);
        }
        public List<SecurityAlert> GetFilteredAlerts(
    AlertStatus? status = null,
    DetectionRuleType? ruleType = null,
    int count = 100)
        {
            count = Math.Clamp(count, 1, 1000);

            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
                SELECT TOP (@Count) *
                FROM SecurityAlert
                WHERE
                    (@Status IS NULL OR Status = @Status)
                AND
                    (@RuleType IS NULL OR RuleType = @RuleType)
                ORDER BY
                    CreatedAt DESC,
                    SecurityAlertID DESC;";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@Count", SqlDbType.Int)
                .Value = count;

            command.Parameters.Add(
                "@Status", SqlDbType.NVarChar, 20)
                .Value = (object?)status?.ToString()
                    ?? DBNull.Value;

            command.Parameters.Add(
                "@RuleType", SqlDbType.NVarChar, 50)
                .Value = (object?)ruleType?.ToString()
                    ?? DBNull.Value;

            return ReadAlerts(command);
        }
        public SecurityAlert? GetLatestAlertByDeduplicationKey(
    string deduplicationKey)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            return GetLatestAlertByDeduplicationKey(
                deduplicationKey,
                connection,
                null);
        }

        private SecurityAlert? GetLatestAlertByDeduplicationKey(
            string deduplicationKey,
            SqlConnection connection,
            SqlTransaction? transaction)
        {
            string query = @"
        SELECT TOP (1) *
        FROM SecurityAlert
        WHERE DeduplicationKey = @DeduplicationKey
        ORDER BY
            LastEventAt DESC,
            SecurityAlertID DESC;";

            using SqlCommand command =
                new SqlCommand(query, connection, transaction);

            command.Parameters.Add(
                "@DeduplicationKey",
                SqlDbType.NVarChar,
                200)
                .Value = deduplicationKey;

            using SqlDataReader reader =
                command.ExecuteReader();

            if (reader.Read())
            {
                return MapSecurityAlert(reader);
            }

            return null;
        }
        public bool UpdateDetectionInformation(
    SecurityAlert alert)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            return UpdateDetectionInformation(
                alert,
                connection,
                null);
        }

        private bool UpdateDetectionInformation(
            SecurityAlert alert,
            SqlConnection connection,
            SqlTransaction? transaction)
        {

            string query = @"
        UPDATE SecurityAlert
        SET
            FirstEventAt =
                CASE
                    WHEN @FirstEventAt < FirstEventAt
                    THEN @FirstEventAt
                    ELSE FirstEventAt
                END,

            LastEventAt = @LastEventAt,
            LastDetectedAt = @LastDetectedAt,
            EventCount = @EventCount,
            DistinctUsernameCount = @DistinctUsernameCount,
            Threshold = @Threshold,
            TimeWindowMinutes = @TimeWindowMinutes,
            Severity = @Severity,
            RuleName = @RuleName,
            Message = @Message,
            DetectionCount = DetectionCount + 1

        WHERE SecurityAlertID = @SecurityAlertID
        AND Status IN ('Open', 'Investigating')
        AND LastDetectedAt < @LastDetectedAt
        AND LastEventAt < @LastEventAt;";

            using SqlCommand command =
                new SqlCommand(query, connection, transaction);

            command.Parameters.Add(
                "@SecurityAlertID", SqlDbType.Int)
                .Value = alert.SecurityAlertID;

            command.Parameters.Add(
                "@FirstEventAt", SqlDbType.DateTime2)
                .Value = alert.FirstEventAt;

            command.Parameters.Add(
                "@LastEventAt", SqlDbType.DateTime2)
                .Value = alert.LastEventAt;

            command.Parameters.Add(
                "@LastDetectedAt", SqlDbType.DateTime2)
                .Value = alert.LastDetectedAt;

            command.Parameters.Add(
                "@EventCount", SqlDbType.Int)
                .Value = alert.EventCount;

            command.Parameters.Add(
                "@DistinctUsernameCount", SqlDbType.Int)
                .Value = (object?)alert.DistinctUsernameCount
                    ?? DBNull.Value;

            command.Parameters.Add(
                "@Threshold", SqlDbType.Int)
                .Value = alert.Threshold;

            command.Parameters.Add(
                "@TimeWindowMinutes", SqlDbType.Int)
                .Value = alert.TimeWindowMinutes;

            command.Parameters.Add(
                "@Severity", SqlDbType.NVarChar, 20)
                .Value = alert.Severity.ToString();

            command.Parameters.Add(
                "@RuleName", SqlDbType.NVarChar, 100)
                .Value = alert.RuleName;

            command.Parameters.Add(
                "@Message", SqlDbType.NVarChar, 500)
                .Value = alert.Message;

            return command.ExecuteNonQuery() > 0;
        }
        public bool UpdateAlertStatus(
    int alertId,
    AlertStatus expectedStatus,
    AlertStatus newStatus,
    int reviewedByAccountId,
    DateTime reviewedAt,
    string? resolutionNote)
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
        UPDATE SecurityAlert
        SET
            Status = @NewStatus,
            ReviewedByAccountID = @ReviewedByAccountID,
            ReviewedAt = @ReviewedAt,
            ResolutionNote = @ResolutionNote

        WHERE SecurityAlertID = @SecurityAlertID
        AND Status = @ExpectedStatus;";

            using SqlCommand command =
                new SqlCommand(query, connection);

            command.Parameters.Add(
                "@SecurityAlertID", SqlDbType.Int)
                .Value = alertId;

            command.Parameters.Add(
                "@ExpectedStatus", SqlDbType.NVarChar, 20)
                .Value = expectedStatus.ToString();

            command.Parameters.Add(
                "@NewStatus", SqlDbType.NVarChar, 20)
                .Value = newStatus.ToString();

            command.Parameters.Add(
                "@ReviewedByAccountID", SqlDbType.Int)
                .Value = reviewedByAccountId;

            command.Parameters.Add(
                "@ReviewedAt", SqlDbType.DateTime2)
                .Value = reviewedAt;

            command.Parameters.Add(
                "@ResolutionNote", SqlDbType.NVarChar, 1000)
                .Value = (object?)resolutionNote
                    ?? DBNull.Value;

            return command.ExecuteNonQuery() > 0;
        }
        public AlertStatistics GetStatistics()
        {
            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            string query = @"
        SELECT
            COUNT(*) AS TotalAlerts,

            COUNT(CASE
                WHEN Status = 'Open'
                THEN 1
            END) AS OpenAlerts,

            COUNT(CASE
                WHEN Status = 'Investigating'
                THEN 1
            END) AS InvestigatingAlerts,

            COUNT(CASE
                WHEN Status = 'Resolved'
                THEN 1
            END) AS ResolvedAlerts,

            COUNT(CASE
                WHEN Status = 'FalsePositive'
                THEN 1
            END) AS FalsePositiveAlerts

        FROM SecurityAlert;";

            using SqlCommand command =
                new SqlCommand(query, connection);

            using SqlDataReader reader =
                command.ExecuteReader();

            if (reader.Read())
            {
                return new AlertStatistics
                {
                    TotalAlerts = reader.GetInt32(
                        reader.GetOrdinal("TotalAlerts")),

                    OpenAlerts = reader.GetInt32(
                        reader.GetOrdinal("OpenAlerts")),

                    InvestigatingAlerts = reader.GetInt32(
                        reader.GetOrdinal("InvestigatingAlerts")),

                    ResolvedAlerts = reader.GetInt32(
                        reader.GetOrdinal("ResolvedAlerts")),

                    FalsePositiveAlerts = reader.GetInt32(
                        reader.GetOrdinal("FalsePositiveAlerts"))
                };
            }

            return new AlertStatistics();
        }
        private void AcquireAlertLock(
    string deduplicationKey,
    SqlConnection connection,
    SqlTransaction transaction)
        {
            using SqlCommand command =
                new SqlCommand(
                    "sp_getapplock",
                    connection,
                    transaction);

            command.CommandType =
                CommandType.StoredProcedure;

            command.Parameters.Add(
                "@Resource",
                SqlDbType.NVarChar,
                255)
                .Value = $"SecurityAlert:{deduplicationKey}";

            command.Parameters.Add(
                "@LockMode",
                SqlDbType.VarChar,
                32)
                .Value = "Exclusive";

            command.Parameters.Add(
                "@LockOwner",
                SqlDbType.VarChar,
                32)
                .Value = "Transaction";

            command.Parameters.Add(
                "@LockTimeout",
                SqlDbType.Int)
                .Value = 5000;

            SqlParameter returnValue =
                command.Parameters.Add(
                    "@ReturnValue",
                    SqlDbType.Int);

            returnValue.Direction =
                ParameterDirection.ReturnValue;

            command.ExecuteNonQuery();

            int result = (int)returnValue.Value;

            if (result < 0)
            {
                throw new InvalidOperationException(
                    $"Could not acquire alert lock. Code: {result}");
            }
        }
        public AlertProcessingResult ProcessAlert(
    SecurityAlert alert,
    int cooldownMinutes)
        {
            ArgumentNullException.ThrowIfNull(alert);

            if (cooldownMinutes <= 0)
            {
                throw new ArgumentException(
                    "Cooldown must be greater than zero.");
            }

            if (string.IsNullOrWhiteSpace(
                alert.DeduplicationKey) || alert.DeduplicationKey.Length > 200)
            {
                throw new ArgumentException(
                    "Deduplication key must contain 1 to 200 characters.");
            }

            using SqlConnection connection =
                new SqlConnection(_connectionString);

            connection.Open();

            using SqlTransaction transaction =
                connection.BeginTransaction(
                    IsolationLevel.ReadCommitted);

            try
            {
                // Lock the deduplication key
                AcquireAlertLock(
                    alert.DeduplicationKey,
                    connection,
                    transaction);

                // Retrieve the latest matching alert
                SecurityAlert? existingAlert =
                    GetLatestAlertByDeduplicationKey(
                        alert.DeduplicationKey,
                        connection,
                        transaction);

                AlertProcessingResult result;

                // Case 1: No existing alert
                if (existingAlert == null)
                {
                    int alertId = CreateAlert(
                        alert,
                        connection,
                        transaction);

                    result = new AlertProcessingResult
                    {
                        SecurityAlertID = alertId,

                        Action = AlertProcessingAction.Created,

                        Message = "New security alert created."
                    };
                }

                // Case 2: No new security events
                else if (alert.LastEventAt <=
                         existingAlert.LastEventAt)
                {
                    result = new AlertProcessingResult
                    {
                        SecurityAlertID =
                            existingAlert.SecurityAlertID,

                        Action =
                            AlertProcessingAction.IgnoredDuplicate,

                        Message = "No new security events detected."
                    };
                }

                // Case 3: Cooldown has expired
                else if (alert.FirstEventAt >=
                         existingAlert.LastEventAt
                             .AddMinutes(cooldownMinutes))
                {
                    int alertId = CreateAlert(
                        alert,
                        connection,
                        transaction);

                    result = new AlertProcessingResult
                    {
                        SecurityAlertID = alertId,

                        Action = AlertProcessingAction.Created,

                        Message = "New activity after cooldown."
                    };
                }

                // Case 4: Existing alert is still active
                else if (existingAlert.Status == AlertStatus.Open ||
                         existingAlert.Status == AlertStatus.Investigating)
                {
                    alert.SecurityAlertID =
                        existingAlert.SecurityAlertID;

                    bool updated = UpdateDetectionInformation(
                        alert,
                        connection,
                        transaction);

                    if (!updated)
                    {
                        throw new InvalidOperationException(
                            "Alert changed during processing.");
                    }

                    result = new AlertProcessingResult
                    {
                        SecurityAlertID =
                            existingAlert.SecurityAlertID,

                        Action = AlertProcessingAction.Updated,

                        Message = "Existing security alert updated."
                    };
                }

                // Case 5: Closed alert within cooldown
                else
                {
                    result = new AlertProcessingResult
                    {
                        SecurityAlertID =
                            existingAlert.SecurityAlertID,

                        Action =
                            AlertProcessingAction.IgnoredCooldown,

                        Message = "Related alert has already been reviewed."
                    };
                }

                transaction.Commit();

                return result;
            }
            catch
            {
                if (transaction.Connection != null)
                {
                    transaction.Rollback();
                }

                throw;
            }
        }

    }
}