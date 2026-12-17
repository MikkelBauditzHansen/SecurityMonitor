using Microsoft.Extensions.Options;
using SecurityMonitor.Models;
using SecurityMonitor.Repo;
using System.Globalization;
using System.Net;

namespace SecurityMonitor.Services
{
    public class SecurityAlertService
    {
        private readonly ISecurityAlertRepo _alertRepo;
        private readonly IAccountRepo _accountRepo;
        private readonly AlertOptions _options;
        private readonly ILogger<SecurityAlertService> _logger;
        public bool IsEnabled => _options.IsEnabled;

        public int CooldownMinutes => _options.CooldownMinutes;
        public SecurityAlertService(
            ISecurityAlertRepo alertRepo,
            IAccountRepo accountRepo,
            IOptions<AlertOptions> options,
            ILogger<SecurityAlertService> logger)
        {
            _alertRepo = alertRepo;
            _accountRepo = accountRepo;
            _options = options.Value;
            _logger = logger;

            ValidateConfiguration();
        }
        private void ValidateConfiguration()
        {
            if (_options.CooldownMinutes <= 0)
            {
                throw new InvalidOperationException(
                    "Alert cooldown must be greater than zero.");
            }
        }
        public string GenerateDeduplicationKey(
    DetectionResult detection)
        {
            ArgumentNullException.ThrowIfNull(detection);

            switch (detection.RuleType)
            {
                case DetectionRuleType.BruteForce:

                    if (string.IsNullOrWhiteSpace(detection.Username))
                    {
                        throw new ArgumentException(
                            "Brute-force detection requires a username.");
                    }

                    return $"BruteForce:" +
                        $"{detection.Username.Trim().ToLowerInvariant()}";


                case DetectionRuleType.PasswordSpraying:

                    if (!IPAddress.TryParse(
                        detection.IPAddress,
                        out IPAddress? ipAddress))
                    {
                        throw new ArgumentException(
                            "Password spraying requires a valid IP address.");
                    }

                    if (ipAddress.IsIPv4MappedToIPv6)
                    {
                        ipAddress = ipAddress.MapToIPv4();
                    }

                    return $"PasswordSpraying:{ipAddress}";


                case DetectionRuleType.RepeatedAccessDenied:

                    if (!detection.AccountID.HasValue ||
                        detection.AccountID.Value <= 0)
                    {
                        throw new ArgumentException(
                            "Access denied detection requires an account ID.");
                    }

                    return "RepeatedAccessDenied:" +
                        detection.AccountID.Value.ToString(
                            CultureInfo.InvariantCulture);


                default:

                    throw new ArgumentException(
                        "Unsupported detection rule.");
            }
        }
        private void ValidateDetectionResult(
    DetectionResult detection)
        {
            ArgumentNullException.ThrowIfNull(detection);

            if (!Enum.IsDefined(
                typeof(DetectionRuleType),
                detection.RuleType))
            {
                throw new ArgumentException(
                    "Invalid detection rule type.");
            }

            if (!Enum.IsDefined(
                typeof(SecuritySeverity),
                detection.Severity))
            {
                throw new ArgumentException(
                    "Invalid severity.");
            }

            if (string.IsNullOrWhiteSpace(detection.RuleName) ||
                detection.RuleName.Length > 100)
            {
                throw new ArgumentException(
                    "Invalid rule name.");
            }

            if (detection.Threshold <= 0 ||
                detection.TimeWindowMinutes <= 0 ||
                detection.EventCount <= 0)
            {
                throw new ArgumentException(
                    "Invalid detection values.");
            }

            if (detection.EventCount < detection.Threshold)
            {
                throw new ArgumentException(
                    "Detection threshold has not been reached.");
            }

            if (detection.FirstEventAt.Kind != DateTimeKind.Utc ||
                detection.LastEventAt.Kind != DateTimeKind.Utc ||
                detection.DetectedAt.Kind != DateTimeKind.Utc)
            {
                throw new ArgumentException(
                    "Detection timestamps must use UTC.");
            }

            if (detection.FirstEventAt > detection.LastEventAt ||
                detection.LastEventAt >= detection.DetectedAt)
            {
                throw new ArgumentException(
                    "Invalid detection timestamps.");
            }

            DateTime windowStart = detection.DetectedAt
                .AddMinutes(-detection.TimeWindowMinutes);

            if (detection.FirstEventAt < windowStart)
            {
                throw new ArgumentException(
                    "Events are outside the detection window.");
            }

            if (detection.Username?.Length > 50 ||
                detection.IPAddress?.Length > 45)
            {
                throw new ArgumentException(
                    "Invalid target information.");
            }

            if (string.IsNullOrWhiteSpace(detection.Message) ||
                detection.Message.Length > 500)
            {
                throw new ArgumentException(
                    "Invalid detection message.");
            }

            if (detection.DistinctUsernameCount.HasValue &&
                (detection.DistinctUsernameCount.Value <= 0 ||
                 detection.DistinctUsernameCount.Value >
                 detection.EventCount))
            {
                throw new ArgumentException(
                    "Invalid distinct username count.");
            }

            if (detection.RuleType ==
                DetectionRuleType.PasswordSpraying)
            {
                if (!detection.DistinctUsernameCount.HasValue ||
                    detection.DistinctUsernameCount.Value <
                    detection.Threshold)
                {
                    throw new ArgumentException(
                        "Password spraying threshold has not been reached.");
                }
            }
        }
        public SecurityAlert CreateAlertFromDetection(
    DetectionResult detection)
        {
            ValidateDetectionResult(detection);

            string deduplicationKey =
                GenerateDeduplicationKey(detection);

            return new SecurityAlert
            {
                RuleType = detection.RuleType,

                RuleName = detection.RuleName,

                Severity = detection.Severity,

                Status = AlertStatus.Open,

                CreatedAt = DateTime.UtcNow,

                FirstEventAt = detection.FirstEventAt,

                LastEventAt = detection.LastEventAt,

                LastDetectedAt = detection.DetectedAt,

                EventCount = detection.EventCount,

                DistinctUsernameCount =
                    detection.DistinctUsernameCount,

                Threshold = detection.Threshold,

                TimeWindowMinutes =
                    detection.TimeWindowMinutes,

                AccountID = detection.AccountID,

                Username = detection.Username,

                IPAddress = detection.IPAddress,

                Message = detection.Message,

                DeduplicationKey = deduplicationKey,

                DetectionCount = 1
            };
        }
        public SecurityAlert? GetAlertById(int id)
        {
            if (id <= 0)
            {
                return null;
            }

            return _alertRepo.GetAlertById(id);
        }

        public List<SecurityAlert> GetRecentAlerts(
            int count = 100)
        {
            count = Math.Clamp(count, 1, 1000);

            return _alertRepo.GetRecentAlerts(count);
        }

        public List<SecurityAlert> GetFilteredAlerts(
            AlertStatus? status = null,
            DetectionRuleType? ruleType = null,
            int count = 100)
        {
            if (status.HasValue &&
                !Enum.IsDefined(
                    typeof(AlertStatus),
                    status.Value))
            {
                throw new ArgumentException(
                    "Invalid alert status.");
            }

            if (ruleType.HasValue &&
                !Enum.IsDefined(
                    typeof(DetectionRuleType),
                    ruleType.Value))
            {
                throw new ArgumentException(
                    "Invalid detection rule type.");
            }

            count = Math.Clamp(count, 1, 1000);

            return _alertRepo.GetFilteredAlerts(
                status,
                ruleType,
                count);
        }

        public AlertStatistics GetStatistics()
        {
            return _alertRepo.GetStatistics();
        }
        public bool IsValidStatusTransition(
    AlertStatus currentStatus,
    AlertStatus newStatus)
        {
            return currentStatus switch
            {
                AlertStatus.Open =>
                    newStatus == AlertStatus.Investigating,

                AlertStatus.Investigating =>
                    newStatus == AlertStatus.Resolved ||
                    newStatus == AlertStatus.FalsePositive,

                AlertStatus.Resolved => false,

                AlertStatus.FalsePositive => false,

                _ => false
            };
        }
        public bool ChangeAlertStatus(
    int alertId,
    AlertStatus expectedStatus,
    AlertStatus newStatus,
    int reviewedByAccountId,
    string? resolutionNote = null)
        {
            if (alertId <= 0 || reviewedByAccountId <= 0)
            {
                return false;
            }

            if (!Enum.IsDefined(typeof(AlertStatus), expectedStatus) ||
                !Enum.IsDefined(typeof(AlertStatus), newStatus))
            {
                return false;
            }

            // Validate administrator
            Account? administrator =
                _accountRepo.GetAccountById(
                    reviewedByAccountId);

            if (administrator == null ||
                administrator.Role != "Admin")
            {
                return false;
            }

            // Retrieve existing alert
            SecurityAlert? alert =
                _alertRepo.GetAlertById(alertId);

            if (alert == null)
            {
                return false;
            }

            // Check expected status
            if (alert.Status != expectedStatus)
            {
                return false;
            }

            // Validate status transition
            if (!IsValidStatusTransition(
                alert.Status,
                newStatus))
            {
                return false;
            }

            // Validate resolution note
            resolutionNote = resolutionNote?.Trim();

            if (resolutionNote?.Length > 1000)
            {
                return false;
            }

            bool isFinalStatus =
                newStatus == AlertStatus.Resolved ||
                newStatus == AlertStatus.FalsePositive;

            if (isFinalStatus &&
                string.IsNullOrWhiteSpace(resolutionNote))
            {
                return false;
            }

            // Update database
            bool updated = _alertRepo.UpdateAlertStatus(
                alertId,
                expectedStatus,
                newStatus,
                reviewedByAccountId,
                DateTime.UtcNow,
                resolutionNote);

            if (updated)
            {
                _logger.LogInformation(
                    "Alert {AlertID} changed from {OldStatus} " +
                    "to {NewStatus} by account {AccountID}.",
                    alertId,
                    expectedStatus,
                    newStatus,
                    reviewedByAccountId);
            }

            return updated;
        }
        public void ProcessDetectionResults(
    IEnumerable<DetectionResult> detections)
        {
            ArgumentNullException.ThrowIfNull(detections);

            if (!IsEnabled)
            {
                return;
            }

            foreach (DetectionResult detection in detections)
            {
                try
                {
                    ProcessDetection(detection);
                }
                catch (Exception ex)
                {
                    _logger.LogError(
                        "Could not process security detection. " +
                        "Exception type: {ExceptionType}.",
                        ex.GetType().Name);
                }
            }
        }
        public AlertProcessingResult? ProcessDetection(
    DetectionResult detection)
        {
            if (!IsEnabled)
            {
                return null;
            }

            SecurityAlert alert =
                CreateAlertFromDetection(detection);

            AlertProcessingResult result =
                _alertRepo.ProcessAlert(
                    alert,
                    CooldownMinutes);

            if (result.Action == AlertProcessingAction.Created ||
                result.Action == AlertProcessingAction.Updated)
            {
                _logger.LogInformation(
                    "Security alert processed. " +
                    "Alert ID: {AlertID}. " +
                    "Rule: {RuleType}. " +
                    "Action: {Action}.",
                    result.SecurityAlertID,
                    alert.RuleType,
                    result.Action);
            }
            else
            {
                _logger.LogDebug(
                    "Security alert ignored. " +
                    "Alert ID: {AlertID}. " +
                    "Action: {Action}.",
                    result.SecurityAlertID,
                    result.Action);
            }

            return result;
        }

    }
}