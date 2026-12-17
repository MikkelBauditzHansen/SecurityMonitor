namespace SecurityMonitor.Models
{
    public class DetectionTestCase
    {
        public string TestID { get; set; } = string.Empty;

        public string Name { get; set; } = string.Empty;

        public DetectionRuleType RuleType { get; set; }

        public int EventCount { get; set; }

        public int DistinctUsernameCount { get; set; }

        public int EventSpacingSeconds { get; set; } = 5;

        public int EventAgeSeconds { get; set; } = 1;

        public bool ExpectedDetection { get; set; }
    }
}