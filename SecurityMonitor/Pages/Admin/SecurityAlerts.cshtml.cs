using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecurityMonitor.Models;
using SecurityMonitor.Services;

namespace SecurityMonitor.Pages.Admin
{
    [Authorize(Roles = "Admin")]
    [ResponseCache(
        Duration = 0,
        Location = ResponseCacheLocation.None,
        NoStore = true)]
    public class SecurityAlertsModel : PageModel
    {
        private readonly SecurityAlertService _alertService;

        private readonly ILogger<SecurityAlertsModel> _logger;

        public SecurityAlertsModel(
            SecurityAlertService alertService,
            ILogger<SecurityAlertsModel> logger)
        {
            _alertService = alertService;
            _logger = logger;
        }

        public List<SecurityAlert> Alerts { get; set; } = new();

        public AlertStatistics Statistics { get; set; } = new();

        public bool DataLoadFailed { get; set; }

        [BindProperty(SupportsGet = true)]
        public AlertStatus? StatusFilter { get; set; }

        [BindProperty(SupportsGet = true)]
        public DetectionRuleType? RuleFilter { get; set; }

        [BindProperty(SupportsGet = true)]
        public int Count { get; set; } = 100;

        public int ActiveAlerts =>
            Statistics.OpenAlerts +
            Statistics.InvestigatingAlerts;

        public double FalsePositivePercentage
        {
            get
            {
                int reviewedAlerts =
                    Statistics.ResolvedAlerts +
                    Statistics.FalsePositiveAlerts;

                if (reviewedAlerts == 0)
                {
                    return 0;
                }

                return (double)Statistics.FalsePositiveAlerts
                    / reviewedAlerts * 100;
            }
        }

        public void OnGet()
        {
            Count = Math.Clamp(Count, 1, 1000);

            if (!ModelState.IsValid)
            {
                return;
            }

            try
            {
                Statistics = _alertService.GetStatistics();

                Alerts = _alertService.GetFilteredAlerts(
                    StatusFilter,
                    RuleFilter,
                    Count);
            }
            catch (Exception ex)
            {
                DataLoadFailed = true;

                _logger.LogError(
                    "Could not load security alerts. " +
                    "Exception type: {ExceptionType}.",
                    ex.GetType().Name);
            }
        }

        public string GetStatusClass(AlertStatus status)
        {
            return status switch
            {
                AlertStatus.Open =>
                    "bg-warning text-dark",

                AlertStatus.Investigating =>
                    "bg-primary",

                AlertStatus.Resolved =>
                    "bg-success",

                AlertStatus.FalsePositive =>
                    "bg-secondary",

                _ => "bg-secondary"
            };
        }

        public string GetSeverityClass(SecuritySeverity severity)
        {
            return severity switch
            {
                SecuritySeverity.Information =>
                    "bg-info text-dark",

                SecuritySeverity.Warning =>
                    "bg-warning text-dark",

                SecuritySeverity.Error =>
                    "bg-danger",

                SecuritySeverity.Critical =>
                    "bg-danger",

                _ => "bg-secondary"
            };
        }

        public string GetAlertTarget(SecurityAlert alert)
        {
            return alert.RuleType switch
            {
                DetectionRuleType.BruteForce =>
                    alert.Username ?? "Unknown username",

                DetectionRuleType.PasswordSpraying =>
                    alert.IPAddress ?? "Unknown IP address",

                DetectionRuleType.RepeatedAccessDenied =>
                    alert.AccountID.HasValue
                        ? $"Account #{alert.AccountID}"
                        : "Unknown account",

                _ => "Unknown target"
            };
        }
    }
}