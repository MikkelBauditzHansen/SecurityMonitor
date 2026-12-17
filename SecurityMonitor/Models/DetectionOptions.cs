namespace SecurityMonitor.Models
{
    public class DetectionOptions
    {
        public int ScanIntervalSeconds { get; set; } = 10;

        public List<DetectionRule> Rules { get; set; } = new();
    }
}