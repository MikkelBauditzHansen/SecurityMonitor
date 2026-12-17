namespace SecurityMonitor.Models
{
    public class SecurityAlert
    {
        public int SecurityAlertID { get; set; }

        // Classification
        public DetectionRuleType RuleType { get; set; }

        public string RuleName { get; set; } = string.Empty;

        public SecuritySeverity Severity { get; set; }

        public AlertStatus Status { get; set; } =
            AlertStatus.Open;


        // Timestamps
        public DateTime CreatedAt { get; set; } =
            DateTime.UtcNow;

        public DateTime FirstEventAt { get; set; }

        public DateTime LastEventAt { get; set; }

        public DateTime LastDetectedAt { get; set; }


        // Detection information
        public int EventCount { get; set; }

        public int? DistinctUsernameCount { get; set; }

        public int Threshold { get; set; }

        public int TimeWindowMinutes { get; set; }


        // Target information
        public int? AccountID { get; set; }

        public string? Username { get; set; }

        public string? IPAddress { get; set; }

        public string Message { get; set; } = string.Empty;


        // Deduplication
        public string DeduplicationKey { get; set; } =
            string.Empty;

        public int DetectionCount { get; set; } = 1;


        // Alert investigation
        public int? ReviewedByAccountID { get; set; }

        public DateTime? ReviewedAt { get; set; }

        public string? ResolutionNote { get; set; }
    }
}