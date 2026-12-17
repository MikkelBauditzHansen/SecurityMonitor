namespace SecurityMonitor.Models
{
    public class AlertOptions
    {
        public bool IsEnabled { get; set; } = true;

        public int CooldownMinutes { get; set; } = 5;
    }
}