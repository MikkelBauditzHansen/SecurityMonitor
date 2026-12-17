namespace SecurityMonitor.Models
{
    public class DetectionTestResult
    {
        public string TestID { get; set; } = string.Empty;

        public string TestName { get; set; } = string.Empty;

        public DetectionRuleType RuleType { get; set; }

        public int Threshold { get; set; }

        public bool ExpectedDetection { get; set; }

        public bool ActualDetection { get; set; }

        public int DetectionCount { get; set; }

        public bool Passed =>
            ExpectedDetection == ActualDetection;
    }
}