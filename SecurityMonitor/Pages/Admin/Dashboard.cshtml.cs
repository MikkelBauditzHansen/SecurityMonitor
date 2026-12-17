using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using SecurityMonitor.Models;
using SecurityMonitor.Services;

namespace SecurityMonitor.Pages.Admin
{
    [Authorize(Roles = "Admin")]
    [ResponseCache(
        Duration = 0,
        Location = ResponseCacheLocation.None,
        NoStore = true)]
    public class DashboardModel : PageModel
    {
        private readonly SecurityLogService _securityLogService;
        private readonly SecurityAlertService _alertService;
        private readonly DetectionStateService _detectionState;
        private readonly DetectionOptions _detectionOptions;
        private readonly AlertOptions _alertOptions;
        private readonly ILogger<DashboardModel> _logger;

        public DashboardModel(
            SecurityLogService securityLogService,
            SecurityAlertService alertService,
            DetectionStateService detectionState,
            IOptions<DetectionOptions> detectionOptions,
            IOptions<AlertOptions> alertOptions,
            ILogger<DashboardModel> logger)
        {
            _securityLogService = securityLogService;
            _alertService = alertService;
            _detectionState = detectionState;
            _detectionOptions = detectionOptions.Value;
            _alertOptions = alertOptions.Value;
            _logger = logger;
        }

        // Security logs

        public SecurityStatistics Statistics { get; set; } = new();

        public List<SecurityLog> RecentLogs { get; set; } = new();

        public List<DailySecurityActivity> DailyActivity
        {
            get;
            set;
        } = new();

        // Security alerts

        public AlertStatistics AlertStatistics
        {
            get;
            set;
        } = new();

        public List<SecurityAlert> RecentAlerts
        {
            get;
            set;
        } = new();

        // Detection engine

        public DetectionSnapshot DetectionSnapshot
        {
            get;
            set;
        } = new();

        public int ScanIntervalSeconds =>
            _detectionOptions.ScanIntervalSeconds;

        public bool AlertingEnabled =>
            _alertOptions.IsEnabled;

        public int CooldownMinutes =>
            _alertOptions.CooldownMinutes;

        // Error handling

        public bool DataLoadFailed { get; set; }

        public bool AlertDataLoadFailed { get; set; }

        public bool DetectionDataLoadFailed { get; set; }

        public DateTime LastRefreshedAt { get; set; }

        public bool IsDetectionStale
        {
            get
            {
                if (!DetectionSnapshot.LastSuccessfulScanAt.HasValue)
                {
                    return true;
                }

                double secondsSinceLastScan =
                    (DateTime.UtcNow -
                     DetectionSnapshot.LastSuccessfulScanAt.Value)
                    .TotalSeconds;

                return secondsSinceLastScan >
                    Math.Max(30, ScanIntervalSeconds * 3);
            }
        }

        public void OnGet()
        {
            LastRefreshedAt = DateTime.UtcNow;

            LoadSecurityLogs();

            LoadSecurityAlerts();

            LoadDetectionStatus();
        }

        private void LoadSecurityLogs()
        {
            try
            {
                Statistics =
                    _securityLogService.GetStatistics();

                RecentLogs =
                    _securityLogService.GetRecentLogs(10);

                DailyActivity =
                    _securityLogService.GetDailyActivity(7);
            }
            catch (Exception ex)
            {
                DataLoadFailed = true;

                _logger.LogError(
                    "Could not load security log statistics. " +
                    "Exception type: {ExceptionType}.",
                    ex.GetType().Name);
            }
        }

        private void LoadSecurityAlerts()
        {
            try
            {
                AlertStatistics =
                    _alertService.GetStatistics();

                RecentAlerts =
                    _alertService.GetRecentAlerts(5);
            }
            catch (Exception ex)
            {
                AlertDataLoadFailed = true;

                _logger.LogError(
                    "Could not load security alert statistics. " +
                    "Exception type: {ExceptionType}.",
                    ex.GetType().Name);
            }
        }

        private void LoadDetectionStatus()
        {
            try
            {
                DetectionSnapshot =
                    _detectionState.GetSnapshot();
            }
            catch (Exception ex)
            {
                DetectionDataLoadFailed = true;

                _logger.LogError(
                    "Could not load detection status. " +
                    "Exception type: {ExceptionType}.",
                    ex.GetType().Name);
            }
        }

        public string GetDetectionStatus()
        {
            if (DetectionDataLoadFailed)
            {
                return "Unavailable";
            }

            if (DetectionSnapshot.ScanSucceeded == false)
            {
                return "Scan Failed";
            }

            if (!DetectionSnapshot.LastScanAt.HasValue)
            {
                return "Waiting for First Scan";
            }

            if (IsDetectionStale)
            {
                return "Stale";
            }

            return "Operational";
        }

        public string GetDetectionStatusClass()
        {
            return GetDetectionStatus() switch
            {
                "Operational" => "bg-success",

                "Waiting for First Scan" =>
                    "bg-secondary",

                "Stale" =>
                    "bg-warning text-dark",

                "Scan Failed" => "bg-danger",

                _ => "bg-secondary"
            };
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

        public double GetBarPercentage(int eventCount)
        {
            if (DailyActivity.Count == 0)
            {
                return 0;
            }

            int maximum =
                DailyActivity.Max(x => x.EventCount);

            if (maximum == 0)
            {
                return 0;
            }

            return (double)eventCount / maximum * 100;
        }

        public string GetAlertPercentage(int count)
        {
            if (AlertStatistics.TotalAlerts == 0)
            {
                return "0%";
            }

            double percentage =
                (double)count /
                AlertStatistics.TotalAlerts * 100;

            return percentage.ToString(
                "F2",
                System.Globalization.CultureInfo.InvariantCulture)
                + "%";
        }

        public string FormatTimestamp(DateTime? timestamp)
        {
            return timestamp.HasValue
                ? timestamp.Value.ToString(
                    "yyyy-MM-dd HH:mm:ss") + " UTC"
                : "N/A";
        }
    }
}