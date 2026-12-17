namespace SecurityMonitor.Models
{
    public class SecurityLog
    {
        public int SecurityLogID { get; set; }

        public DateTime Timestamp { get; set; }
            = DateTime.UtcNow;

        public SecurityEventType EventType { get; set; }

        public SecuritySeverity Severity { get; set; }

        public int? AccountID { get; set; }

        public string? Username { get; set; }

        public string? IPAddress { get; set; }

        public string RequestPath { get; set; }
            = string.Empty;

        public string HttpMethod { get; set; }
            = string.Empty;

        public string? UserAgent { get; set; }

        public string CorrelationID { get; set; }
            = string.Empty;

        public string Message { get; set; }
            = string.Empty;
    }
}