namespace SecurityMonitor.Models
{
    public class SecurityStatistics
    {
        public int TotalEvents { get; set; }

        public int SuccessfulLogins { get; set; }

        public int FailedLogins { get; set; }

        public int Logouts { get; set; }

        public int AuthenticationRequired { get; set; }

        public int AccessDenied { get; set; }
    }
}