using SecurityMonitor.Models;
using SecurityMonitor.Repo;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Logging;

namespace SecurityMonitor.Services
{
    public class SecurityAlertTestService
    {
        private readonly ISecurityLogRepo _securityLogRepo;
        private readonly ISecurityAlertRepo _securityAlertRepo;
        private readonly DetectionService _detectionService;
        private readonly SecurityAlertService _securityAlertService;

        public SecurityAlertTestService(
            ISecurityLogRepo securityLogRepo,
            ISecurityAlertRepo securityAlertRepo,
            DetectionService detectionService,
            SecurityAlertService securityAlertService)
        {
            _securityLogRepo = securityLogRepo;
            _securityAlertRepo = securityAlertRepo;
            _detectionService = detectionService;
            _securityAlertService = securityAlertService;
        }

        public void RunDeduplicationTest()
        {
            string username =
                "dedup-" + Guid.NewGuid().ToString("N");

            DateTime startTime = new DateTime(
                2020, 6, 1, 12, 0, 0,
                DateTimeKind.Utc);

            const int eventCount = 8;
            const int scanInterval = 10;
            const int duration = 180;

            int positiveDetections = 0;
            int totalScans = 0;

            int alertsBefore =
                _securityAlertRepo.GetStatistics().TotalAlerts;

            var rule = _detectionService.GetRules()
                .Single(r =>
                    r.RuleType == DetectionRuleType.BruteForce);

            rule.Threshold = 5;
            rule.TimeWindowMinutes = 2;
            rule.IsEnabled = true;

            // Generate eight failed login events
            for (int i = 0; i < eventCount; i++)
            {
                var log = new SecurityLog
                {
                    Timestamp = startTime.AddSeconds(i * 5),
                    EventType = SecurityEventType.LoginFailed,
                    Severity = SecuritySeverity.Warning,
                    Username = username,
                    IPAddress = "192.0.2.10",
                    RequestPath = "/Account/Login",
                    HttpMethod = "POST",
                    UserAgent = "SecurityMonitorTest",
                    CorrelationID = Guid.NewGuid().ToString(),
                    Message = "Synthetic deduplication test event."
                };

                _securityLogRepo.CreateLog(log);
            }

            Console.WriteLine();
            Console.WriteLine("=== DEDUPLICATION TEST ===");
            Console.WriteLine($"Test username: {username}");
            Console.WriteLine($"Generated logs: {eventCount}");
            Console.WriteLine();

            // Simulate a scan every ten seconds
            for (int seconds = scanInterval;
                seconds <= duration;
                seconds += scanInterval)
            {
                DateTime evaluationTime =
                    startTime.AddSeconds(seconds);

                totalScans++;

                var results = _detectionService
                    .EvaluateRule(rule, evaluationTime)
                    .Where(r => r.Username == username)
                    .ToList();

                positiveDetections += results.Count;

                foreach (var result in results)
                {
                    _securityAlertService
                        .ProcessDetection(result);
                }

                Console.WriteLine(
                    $"Scan {totalScans:D2} | " +
                    $"Time: {evaluationTime:HH:mm:ss} | " +
                    $"Detections: {results.Count} | " +
                    $"Matching events: " +
                    $"{results.Sum(r => r.EventCount)}");
            }

            int alertsAfter =
                _securityAlertRepo.GetStatistics().TotalAlerts;

            int createdAlerts = alertsAfter - alertsBefore;

            double reduction = positiveDetections == 0
                ? 0
                : (1.0 - (double)createdAlerts /
                    positiveDetections) * 100;

            bool passed =
                totalScans == 18 &&
                positiveDetections == 11 &&
                createdAlerts == 1;

            Console.WriteLine();
            Console.WriteLine("=== TEST RESULTS ===");

            Console.WriteLine(
                $"Security logs: {eventCount}");

            Console.WriteLine(
                $"Total scans: {totalScans}");

            Console.WriteLine(
                $"Positive detections: {positiveDetections}");

            Console.WriteLine(
                $"Alerts without deduplication (calculated): " +
                $"{positiveDetections}");

            Console.WriteLine(
                $"Alerts with deduplication: {createdAlerts}");

            Console.WriteLine(
                $"Alert reduction: {reduction:F1} %");

            Console.WriteLine(
                $"Result: {(passed ? "PASS" : "FAIL")}");
        }
        public void RunCooldownTests(
    IAccountRepo accountRepo,
    ILogger<SecurityAlertService> alertLogger)
        {
            int[] cooldownValues = { 2, 5, 10 };
            int[] expectedAlerts = { 4, 3, 2 };

            int[] groupOffsets = { 0, 3, 9, 25 };

            DateTime startTime = new DateTime(
                2020, 7, 1, 12, 0, 0,
                DateTimeKind.Utc);

            var rule = _detectionService.GetRules()
                .Single(r =>
                    r.RuleType == DetectionRuleType.BruteForce);

            rule.Threshold = 5;
            rule.TimeWindowMinutes = 2;
            rule.IsEnabled = true;

            int passedTests = 0;

            Console.WriteLine();
            Console.WriteLine("=== COOLDOWN TESTS ===");

            for (int test = 0; test < cooldownValues.Length; test++)
            {
                int cooldown = cooldownValues[test];

                string username =
                    "cooldown-" + Guid.NewGuid().ToString("N");

                var options = Options.Create(new AlertOptions
                {
                    IsEnabled = true,
                    CooldownMinutes = cooldown
                });

                var alertService = new SecurityAlertService(
                    _securityAlertRepo,
                    accountRepo,
                    options,
                    alertLogger);

                int alertsBefore =
                    _securityAlertRepo.GetStatistics().TotalAlerts;

                int totalDetections = 0;

                Console.WriteLine();
                Console.WriteLine(
                    $"=== COOLDOWN: {cooldown} MINUTES ===");

                Console.WriteLine($"Test username: {username}");

                for (int group = 0;
                    group < groupOffsets.Length;
                    group++)
                {
                    DateTime groupStart =
                        startTime.AddMinutes(groupOffsets[group]);

                    // Generate five failed login events
                    for (int i = 0; i < 5; i++)
                    {
                        var log = new SecurityLog
                        {
                            Timestamp = groupStart.AddSeconds(i * 5),
                            EventType = SecurityEventType.LoginFailed,
                            Severity = SecuritySeverity.Warning,
                            Username = username,
                            IPAddress = "192.0.2.20",
                            RequestPath = "/Account/Login",
                            HttpMethod = "POST",
                            UserAgent = "SecurityMonitorTest",
                            CorrelationID = Guid.NewGuid().ToString(),
                            Message = "Synthetic cooldown test event."
                        };

                        _securityLogRepo.CreateLog(log);
                    }

                    // Evaluate ten seconds after the final event
                    DateTime evaluationTime =
                        groupStart.AddSeconds(30);

                    var results = _detectionService
                        .EvaluateRule(rule, evaluationTime)
                        .Where(r => r.Username == username)
                        .ToList();

                    totalDetections += results.Count;

                    foreach (var result in results)
                    {
                        alertService.ProcessDetection(result);
                    }

                    int currentAlerts =
                        _securityAlertRepo.GetStatistics().TotalAlerts
                        - alertsBefore;

                    Console.WriteLine(
                        $"Group G{group + 1} | " +
                        $"Time: {groupStart:HH:mm:ss} | " +
                        $"Detections: {results.Count} | " +
                        $"Total alerts: {currentAlerts}");
                }

                int alertsAfter =
                    _securityAlertRepo.GetStatistics().TotalAlerts;

                int createdAlerts = alertsAfter - alertsBefore;

                bool passed =
                    totalDetections == 4 &&
                    createdAlerts == expectedAlerts[test];

                if (passed)
                {
                    passedTests++;
                }

                Console.WriteLine();
                Console.WriteLine(
                    $"Generated logs: 20");

                Console.WriteLine(
                    $"Positive detections: {totalDetections}");

                Console.WriteLine(
                    $"Expected alerts: {expectedAlerts[test]}");

                Console.WriteLine(
                    $"Actual alerts: {createdAlerts}");

                Console.WriteLine(
                    $"Result: {(passed ? "PASS" : "FAIL")}");
            }

            Console.WriteLine();
            Console.WriteLine(
                $"Passed: {passedTests}/{cooldownValues.Length}");
        }
    }
}