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
    public class DetectionsModel : PageModel
    {
        private readonly DetectionService _detectionService;

        private readonly DetectionStateService _detectionState;

        private readonly DetectionOptions _options;

        private readonly ILogger<DetectionsModel> _logger;

        public DetectionsModel(
            DetectionService detectionService,
            DetectionStateService detectionState,
            IOptions<DetectionOptions> options,
            ILogger<DetectionsModel> logger)
        {
            _detectionService = detectionService;
            _detectionState = detectionState;
            _options = options.Value;
            _logger = logger;
        }

        public DetectionSnapshot Snapshot { get; private set; }
            = new();

        public List<DetectionRule> Rules { get; private set; }
            = new();

        public int ActiveRuleCount =>
            Rules.Count(rule => rule.IsEnabled);

        public int DetectionCount =>
            Snapshot.Results.Count;

        public int ScanIntervalSeconds =>
            _options.ScanIntervalSeconds;

        public bool DataLoadFailed { get; private set; }

        public bool IsSnapshotStale
        {
            get
            {
                if (!Snapshot.LastSuccessfulScanAt.HasValue)
                {
                    return false;
                }

                double ageSeconds =
                    (DateTime.UtcNow -
                    Snapshot.LastSuccessfulScanAt.Value)
                    .TotalSeconds;

                return ageSeconds >
                    Math.Max(30, ScanIntervalSeconds * 3.0);
            }
        }

        public void OnGet()
        {
            try
            {
                Rules = _detectionService.GetRules();

                Snapshot = _detectionState.GetSnapshot();
            }
            catch (Exception ex)
            {
                DataLoadFailed = true;

                _logger.LogError(
                    "Failed to load detection page. " +
                    "ErrorType: {ErrorType}",
                    ex.GetType().Name);
            }
        }

        public string GetSeverityClass(
            SecuritySeverity severity)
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
                    "bg-dark",

                _ => "bg-secondary"
            };
        }

        public string GetDetectionTarget(
            DetectionResult result)
        {
            return result.RuleType switch
            {
                DetectionRuleType.BruteForce =>
                    $"Username: {result.Username ?? "Unknown"}",

                DetectionRuleType.PasswordSpraying =>
                    $"IP address: {result.IPAddress ?? "Unknown"}",

                DetectionRuleType.RepeatedAccessDenied =>
                    $"Account ID: " +
                    $"{result.AccountID?.ToString() ?? "Unknown"}",

                _ => "Unknown target"
            };
        }

        public string GetThresholdDescription(
            DetectionRule rule)
        {
            return rule.RuleType switch
            {
                DetectionRuleType.BruteForce =>
                    $"{rule.Threshold} failed login attempts",

                DetectionRuleType.PasswordSpraying =>
                    $"{rule.Threshold} different usernames",

                DetectionRuleType.RepeatedAccessDenied =>
                    $"{rule.Threshold} access denied events",

                _ => $"{rule.Threshold} events"
            };
        }
    }
}