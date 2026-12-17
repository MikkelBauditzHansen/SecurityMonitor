namespace SecurityMonitor.Models
{
    public class DetectionResult
    {
        public DetectionRuleType RuleType { get; set; }

        public string RuleName { get; set; } = string.Empty;

        public SecuritySeverity Severity { get; set; }

        public DateTime DetectedAt { get; set; } = DateTime.UtcNow;

        public DateTime FirstEventAt { get; set; }

        public DateTime LastEventAt { get; set; }

        public int EventCount { get; set; }

        public int? DistinctUsernameCount { get; set; }

        public int Threshold { get; set; }

        public int TimeWindowMinutes { get; set; }

        public int? AccountID { get; set; }

        public string? Username { get; set; }

        public string? IPAddress { get; set; }

        public string Message { get; set; } = string.Empty;
    }
}