using SecurityMonitor.Models;
using SecurityMonitor.Repo;
using System.Security.Claims;

namespace SecurityMonitor.Services
{
    public class SecurityLogService
    {
        private readonly ISecurityLogRepo _securityLogRepo;
        private readonly IHttpContextAccessor _httpContextAccessor;
        private readonly ILogger<SecurityLogService> _logger;

        public SecurityLogService(
            ISecurityLogRepo securityLogRepo,
            IHttpContextAccessor httpContextAccessor,
            ILogger<SecurityLogService> logger)
        {
            _securityLogRepo = securityLogRepo;
            _httpContextAccessor = httpContextAccessor;
            _logger = logger;
        }

        // Successful login
        public void LogLoginSuccess(Account account)
        {
            CreateLog(
                SecurityEventType.LoginSuccess,
                SecuritySeverity.Information,
                "User logged in successfully.",
                account.AccountID,
                account.Username);
        }

        // Failed login
        public void LogLoginFailed(string username)
        {
            CreateLog(
                SecurityEventType.LoginFailed,
                SecuritySeverity.Warning,
                "Invalid username or password.",
                null,
                username?.Trim());
        }

        // Logout
        public void LogLogout(int accountId, string username)
        {
            CreateLog(
                SecurityEventType.Logout,
                SecuritySeverity.Information,
                "User logged out.",
                accountId,
                username);
        }

        // Unauthenticated access attempt
        public void LogAuthenticationRequired()
        {
            CreateLog(
                SecurityEventType.AuthenticationRequired,
                SecuritySeverity.Information,
                "Unauthenticated request to protected page.");
        }

        // Unauthorized access attempt
        public void LogAccessDenied()
        {
            HttpContext? context =
                _httpContextAccessor.HttpContext;

            int? accountId = null;
            string? username = null;

            if (context?.User.Identity?.IsAuthenticated == true)
            {
                string? accountIdClaim = context.User
                    .FindFirstValue(ClaimTypes.NameIdentifier);

                if (int.TryParse(accountIdClaim, out int id))
                {
                    accountId = id;
                }

                username = context.User.Identity.Name;
            }

            CreateLog(
                SecurityEventType.AccessDenied,
                SecuritySeverity.Warning,
                "User does not have permission to access the requested page.",
                accountId,
                username);
        }

        // Central log creation
        private void CreateLog(
            SecurityEventType eventType,
            SecuritySeverity severity,
            string message,
            int? accountId = null,
            string? username = null)
        {
            HttpContext? context =
                _httpContextAccessor.HttpContext;

            SecurityLog log = new SecurityLog
            {
                Timestamp = DateTime.UtcNow,

                EventType = eventType,

                Severity = severity,

                AccountID = accountId,

                Username = Sanitize(username, 50),

                IPAddress = Sanitize(
                    context?.Connection.RemoteIpAddress
                        ?.ToString(), 45),

                RequestPath = Sanitize(
                    context?.Request.Path.ToString(), 2048)
                    ?? "N/A",

                HttpMethod = Sanitize(
                    context?.Request.Method, 10)
                    ?? "N/A",

                UserAgent = Sanitize(
                    context?.Request.Headers["User-Agent"]
                        .ToString(), 512),

                CorrelationID = Sanitize(
                    context?.TraceIdentifier, 128)
                    ?? Guid.NewGuid().ToString(),

                Message = Sanitize(message, 500)
                    ?? "Security event."
            };

            try
            {
                _securityLogRepo.CreateLog(log);
            }
            catch (Exception ex)
            {
                _logger.LogError(
                    "Security logging failed. " +
                    "ErrorType: {ErrorType} | " +
                    "Timestamp: {Timestamp} | " +
                    "EventType: {EventType} | " +
                    "Severity: {Severity} | " +
                    "AccountID: {AccountID} | " +
                    "RequestPath: {RequestPath} | " +
                    "CorrelationID: {CorrelationID}",

                    ex.GetType().Name,
                    log.Timestamp,
                    log.EventType,
                    log.Severity,
                    log.AccountID,
                    log.RequestPath,
                    log.CorrelationID);
            }
        }

        // Sanitize untrusted log data
        private static string? Sanitize(
            string? value,
            int maxLength)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return null;
            }

            string sanitized = new string(
                value.Where(c => !char.IsControl(c))
                    .ToArray());

            if (string.IsNullOrWhiteSpace(sanitized))
            {
                return null;
            }

            if (sanitized.Length > maxLength)
            {
                sanitized = sanitized.Substring(0, maxLength);
            }

            return sanitized;
        }

        // Retrieve security logs
        public List<SecurityLog> GetRecentLogs(int count = 100)
        {
            return _securityLogRepo.GetRecentLogs(count);
        }

        public List<SecurityLog> GetLogsByEventType(
            SecurityEventType eventType)
        {
            return _securityLogRepo.GetLogsByEventType(eventType);
        }

        public List<SecurityLog> GetLogsByTimeRange(
            DateTime from,
            DateTime to)
        {
            if (from.Kind != DateTimeKind.Utc ||
                to.Kind != DateTimeKind.Utc)
            {
                throw new ArgumentException(
                    "Timestamps must be in UTC.");
            }

            return _securityLogRepo.GetLogsByTimeRange(from, to);
        }

        public List<SecurityLog> GetLogsByUsername(string username)
        {
            if (string.IsNullOrWhiteSpace(username))
            {
                return new List<SecurityLog>();
            }

            username = username.Trim();

            if (username.Length > 50)
            {
                return new List<SecurityLog>();
            }

            return _securityLogRepo.GetLogsByUsername(username);
        }

        public List<SecurityLog> GetFilteredLogs(
            SecurityEventType? eventType = null,
            string? username = null,
            int count = 100)
        {
            if (eventType.HasValue &&
                !Enum.IsDefined(
                    typeof(SecurityEventType),
                    eventType.Value))
            {
                throw new ArgumentException(
                    "Invalid security event type.");
            }

            if (string.IsNullOrWhiteSpace(username))
            {
                username = null;
            }
            else
            {
                username = username.Trim();

                if (username.Length > 50)
                {
                    throw new ArgumentException(
                        "Username cannot exceed 50 characters.");
                }
            }

            count = Math.Clamp(count, 1, 1000);

            return _securityLogRepo.GetFilteredLogs(
                eventType,
                username,
                count);
        }

        public SecurityStatistics GetStatistics()
        {
            return _securityLogRepo.GetStatistics();
        }

        public List<DailySecurityActivity> GetDailyActivity(
            int days = 7)
        {
            days = Math.Clamp(days, 1, 30);

            DateTime today = DateTime.UtcNow.Date;

            DateTime from = today.AddDays(-(days - 1));

            DateTime to = today.AddDays(1);

            var activity = _securityLogRepo.GetDailyActivity(
                from, to);

            List<DailySecurityActivity> result = new();

            for (int i = 0; i < days; i++)
            {
                DateTime date = from.AddDays(i);

                var existingActivity = activity.FirstOrDefault(
                    a => a.Date.Date == date);

                result.Add(new DailySecurityActivity
                {
                    Date = date,

                    EventCount = existingActivity?.EventCount ?? 0
                });
            }

            return result;
        }
    }
}