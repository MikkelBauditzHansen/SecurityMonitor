using SecurityMonitor.Models;

namespace SecurityMonitor.Services
{
    public class DetectionStateService
    {
        private readonly object _lock = new();

        private DetectionSnapshot _snapshot = new();

        public void UpdateResults(
            DateTime scanTime,
            int evaluatedRuleCount,
            long durationMilliseconds,
            List<DetectionResult> results)
        {
            lock (_lock)
            {
                _snapshot = new DetectionSnapshot
                {
                    LastScanAt = scanTime,

                    LastSuccessfulScanAt = scanTime,

                    ScanSucceeded = true,

                    EvaluatedRuleCount = evaluatedRuleCount,

                    ScanDurationMilliseconds =
                        durationMilliseconds,

                    ErrorMessage = null,

                    Results = results
                        .Select(CopyResult)
                        .ToList()
                };
            }
        }

        public void SetScanFailed(
            DateTime scanTime,
            long durationMilliseconds,
            string errorMessage)
        {
            lock (_lock)
            {
                _snapshot.LastScanAt = scanTime;

                _snapshot.ScanSucceeded = false;

                _snapshot.ScanDurationMilliseconds =
                    durationMilliseconds;

                _snapshot.ErrorMessage = errorMessage;
            }
        }

        public DetectionSnapshot GetSnapshot()
        {
            lock (_lock)
            {
                return new DetectionSnapshot
                {
                    LastScanAt = _snapshot.LastScanAt,

                    LastSuccessfulScanAt =
                        _snapshot.LastSuccessfulScanAt,

                    ScanSucceeded = _snapshot.ScanSucceeded,

                    EvaluatedRuleCount =
                        _snapshot.EvaluatedRuleCount,

                    ScanDurationMilliseconds =
                        _snapshot.ScanDurationMilliseconds,

                    ErrorMessage = _snapshot.ErrorMessage,

                    Results = _snapshot.Results
                        .Select(CopyResult)
                        .ToList()
                };
            }
        }

        private static DetectionResult CopyResult(
            DetectionResult result)
        {
            return new DetectionResult
            {
                RuleType = result.RuleType,
                RuleName = result.RuleName,
                Severity = result.Severity,
                DetectedAt = result.DetectedAt,
                FirstEventAt = result.FirstEventAt,
                LastEventAt = result.LastEventAt,
                EventCount = result.EventCount,
                DistinctUsernameCount =
                    result.DistinctUsernameCount,
                Threshold = result.Threshold,
                TimeWindowMinutes = result.TimeWindowMinutes,
                AccountID = result.AccountID,
                Username = result.Username,
                IPAddress = result.IPAddress,
                Message = result.Message
            };
        }
    }
}