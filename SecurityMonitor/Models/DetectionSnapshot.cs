namespace SecurityMonitor.Models
{
    public class DetectionSnapshot
    {
        public DateTime? LastScanAt { get; set; }

        public DateTime? LastSuccessfulScanAt { get; set; }

        public bool? ScanSucceeded { get; set; }

        public int EvaluatedRuleCount { get; set; }

        public long ScanDurationMilliseconds { get; set; }

        public string? ErrorMessage { get; set; }

        public List<DetectionResult> Results { get; set; }
            = new();
    }
}