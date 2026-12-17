using Microsoft.Extensions.Options;
using SecurityMonitor.Models;
using SecurityMonitor.Repo;

namespace SecurityMonitor.Services
{
    public class DetectionService
    {
        private readonly ISecurityLogRepo _securityLogRepo;
        private readonly DetectionOptions _options;
        private readonly ILogger<DetectionService> _logger;

        public DetectionService(
            ISecurityLogRepo securityLogRepo,
            IOptions<DetectionOptions> options,
            ILogger<DetectionService> logger)
        {
            _securityLogRepo = securityLogRepo;
            _options = options.Value;
            _logger = logger;

            ValidateConfiguration();
        }
        private void ValidateConfiguration()
        {
            if (_options.ScanIntervalSeconds <= 0)
            {
                throw new InvalidOperationException(
                    "Scan interval must be greater than zero.");
            }

            if (_options.Rules == null ||
                _options.Rules.Count == 0)
            {
                throw new InvalidOperationException(
                    "No detection rules have been configured.");
            }

            HashSet<DetectionRuleType> configuredRuleTypes = new();

            foreach (var rule in _options.Rules)
            {
                ValidateRule(rule);

                if (!configuredRuleTypes.Add(rule.RuleType))
                {
                    throw new InvalidOperationException(
                        $"Duplicate detection rule: {rule.RuleType}");
                }
            }
        }
        private static void ValidateRule(DetectionRule rule)
        {
            if (!Enum.IsDefined(
                typeof(DetectionRuleType), rule.RuleType))
            {
                throw new InvalidOperationException(
                    "Invalid detection rule type.");
            }

            if (string.IsNullOrWhiteSpace(rule.Name))
            {
                throw new InvalidOperationException(
                    "Detection rule must have a name.");
            }

            if (rule.Threshold <= 0)
            {
                throw new InvalidOperationException(
                    $"Invalid threshold for rule: {rule.Name}");
            }

            if (rule.TimeWindowMinutes <= 0)
            {
                throw new InvalidOperationException(
                    $"Invalid time window for rule: {rule.Name}");
            }

            if (!Enum.IsDefined(
                typeof(SecuritySeverity), rule.Severity))
            {
                throw new InvalidOperationException(
                    $"Invalid severity for rule: {rule.Name}");
            }

            SecurityEventType expectedEventType =
                rule.RuleType switch
                {
                    DetectionRuleType.BruteForce =>
                        SecurityEventType.LoginFailed,

                    DetectionRuleType.PasswordSpraying =>
                        SecurityEventType.LoginFailed,

                    DetectionRuleType.RepeatedAccessDenied =>
                        SecurityEventType.AccessDenied,

                    _ => throw new InvalidOperationException(
                        "Unsupported detection rule type.")
                };

            if (rule.EventType != expectedEventType)
            {
                throw new InvalidOperationException(
                    $"Invalid event type for rule: {rule.Name}");
            }
        }
        public List<DetectionRule> GetRules()
        {
            return _options.Rules
                .Select(CopyRule)
                .ToList();
        }

        public List<DetectionRule> GetEnabledRules()
        {
            return _options.Rules
                .Where(rule => rule.IsEnabled)
                .Select(CopyRule)
                .ToList();
        }
        private static DetectionRule CopyRule(DetectionRule rule)
        {
            return new DetectionRule
            {
                RuleType = rule.RuleType,
                Name = rule.Name,
                Description = rule.Description,
                EventType = rule.EventType,
                Threshold = rule.Threshold,
                TimeWindowMinutes = rule.TimeWindowMinutes,
                Severity = rule.Severity,
                IsEnabled = rule.IsEnabled
            };
        }
        public List<DetectionResult> EvaluateAllRules()
        {
            return EvaluateAllRules(DateTime.UtcNow);
        }

        public List<DetectionResult> EvaluateAllRules(
            DateTime evaluationTime)
        {
            if (evaluationTime.Kind != DateTimeKind.Utc)
            {
                throw new ArgumentException(
                    "Evaluation time must be in UTC.");
            }

            List<DetectionResult> results = new();

            foreach (var rule in GetEnabledRules())
            {
                List<DetectionResult> ruleResults =
                    EvaluateRule(rule, evaluationTime);

                results.AddRange(ruleResults);
            }

            return results;
        }
        public List<DetectionResult> EvaluateRule(
    DetectionRule rule,
    DateTime evaluationTime)
        {
            ValidateRule(rule);

            if (evaluationTime.Kind != DateTimeKind.Utc)
            {
                throw new ArgumentException(
                    "Evaluation time must be in UTC.");
            }

            if (!rule.IsEnabled)
            {
                return new List<DetectionResult>();
            }

            DateTime to = evaluationTime;

            DateTime from = to.AddMinutes(
                -rule.TimeWindowMinutes);

            try
            {
                return rule.RuleType switch
                {
                    DetectionRuleType.BruteForce =>
                        EvaluateBruteForce(rule, from, to),

                    DetectionRuleType.PasswordSpraying =>
                        EvaluatePasswordSpraying(rule, from, to),

                    DetectionRuleType.RepeatedAccessDenied =>
                        EvaluateRepeatedAccessDenied(rule, from, to),

                    _ => throw new InvalidOperationException(
                        "Unsupported detection rule.")
                };
            }
            catch (Exception ex)
            {
                _logger.LogError(
                    "Detection rule {RuleType} failed. " +
                    "ErrorType: {ErrorType}",
                    rule.RuleType,
                    ex.GetType().Name);

                throw;
            }
        }
        private List<DetectionResult> EvaluateBruteForce(
             DetectionRule rule,
             DateTime from,
             DateTime to)
        {
            List<DetectionResult> results = new();

            var groups = _securityLogRepo.GetFailedLoginsByUsername(
                from,
                to,
                rule.Threshold);

            foreach (var group in groups)
            {
                string message =
                    $"Possible brute-force activity detected against " +
                    $"username '{group.Username}'. " +
                    $"{group.EventCount} failed login attempts " +
                    $"within a {rule.TimeWindowMinutes}-minute window.";

                DetectionResult result = CreateDetectionResult(
                    rule,
                    group,
                    to,
                    message);

                results.Add(result);
            }

            return results;
        }

        private List<DetectionResult> EvaluatePasswordSpraying(
            DetectionRule rule,
            DateTime from,
            DateTime to)
        {
            List<DetectionResult> results = new();

            var groups = _securityLogRepo.GetFailedLoginsByIPAddress(
                from,
                to,
                rule.Threshold);

            foreach (var group in groups)
            {
                string message =
                    $"Possible password spraying activity detected " +
                    $"from IP address '{group.IPAddress}'. " +
                    $"{group.EventCount} failed login attempts against " +
                    $"{group.DistinctUsernameCount} different usernames " +
                    $"within a {rule.TimeWindowMinutes}-minute window.";

                DetectionResult result = CreateDetectionResult(
                    rule,
                    group,
                    to,
                    message);

                results.Add(result);
            }

            return results;
        }

        private List<DetectionResult> EvaluateRepeatedAccessDenied(
            DetectionRule rule,
            DateTime from,
            DateTime to)
        {
            List<DetectionResult> results = new();

            var groups = _securityLogRepo.GetAccessDeniedByAccount(
                from,
                to,
                rule.Threshold);

            foreach (var group in groups)
            {
                string message =
                    $"Repeated unauthorized access attempts detected " +
                    $"for account ID '{group.AccountID}'. " +
                    $"{group.EventCount} access denied events " +
                    $"within a {rule.TimeWindowMinutes}-minute window.";

                DetectionResult result = CreateDetectionResult(
                    rule,
                    group,
                    to,
                    message);

                results.Add(result);
            }

            return results;
        }
        private static DetectionResult CreateDetectionResult(
            DetectionRule rule,
            SecurityEventGroup group,
            DateTime detectedAt,
            string message)
        {
            return new DetectionResult
            {
                RuleType = rule.RuleType,

                RuleName = rule.Name,

                Severity = rule.Severity,

                DetectedAt = detectedAt,

                FirstEventAt = group.FirstEventAt,

                LastEventAt = group.LastEventAt,

                EventCount = group.EventCount,

                DistinctUsernameCount =
                    group.DistinctUsernameCount,

                Threshold = rule.Threshold,

                TimeWindowMinutes = rule.TimeWindowMinutes,

                AccountID = group.AccountID,

                Username = group.Username,

                IPAddress = group.IPAddress,

                Message = message
            };
        }
    }
}