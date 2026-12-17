namespace SecurityMonitor.Models
{
    public class AlertProcessingResult
    {
        public int SecurityAlertID { get; set; }

        public AlertProcessingAction Action { get; set; }

        public string Message { get; set; } = string.Empty;
    }
}