namespace SecurityMonitor.Models
{
    public class DetectionRule
    {
        public DetectionRuleType RuleType { get; set; }

        public string Name { get; set; } = string.Empty;

        public string Description { get; set; } = string.Empty;

        public SecurityEventType EventType { get; set; }

        public int Threshold { get; set; }

        public int TimeWindowMinutes { get; set; }

        public SecuritySeverity Severity { get; set; }

        public bool IsEnabled { get; set; } = true;
    }
}