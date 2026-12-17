namespace SecurityMonitor.Models
{
    public class AlertStatistics
    {
        public int TotalAlerts { get; set; }

        public int OpenAlerts { get; set; }

        public int InvestigatingAlerts { get; set; }

        public int ResolvedAlerts { get; set; }

        public int FalsePositiveAlerts { get; set; }


        public int ActiveAlerts =>
            OpenAlerts + InvestigatingAlerts;


        public int ReviewedAlerts =>
            ResolvedAlerts + FalsePositiveAlerts;


        public double? FalsePositivePercentage =>
            ReviewedAlerts == 0
                ? null
                : (double)FalsePositiveAlerts /
                    ReviewedAlerts * 100;
    }
}