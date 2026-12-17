namespace SecurityMonitor.Models
{
    public class SecurityEventGroup
    {
        public int? AccountID { get; set; }

        public string? Username { get; set; }

        public string? IPAddress { get; set; }

        public int EventCount { get; set; }

        public int? DistinctUsernameCount { get; set; }

        public DateTime FirstEventAt { get; set; }

        public DateTime LastEventAt { get; set; }
    }
}