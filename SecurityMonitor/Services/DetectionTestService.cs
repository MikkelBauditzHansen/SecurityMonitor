using SecurityMonitor.Models;
using SecurityMonitor.Repo;

namespace SecurityMonitor.Services
{
    public class DetectionTestService
    {
        private readonly ISecurityLogRepo _securityLogRepo;

        private readonly DetectionService _detectionService;

        private DateTime _nextEvaluationTime =
            new DateTime(
                2020, 1, 1, 12, 0, 0,
                DateTimeKind.Utc);

        public DetectionTestService(
            ISecurityLogRepo securityLogRepo,
            DetectionService detectionService)
        {
            _securityLogRepo = securityLogRepo;
            _detectionService = detectionService;
        }

        public DetectionTestResult RunTest(
            DetectionTestCase testCase,
            int? threshold = null)
        {
            // Separate the test scenarios in time
            DateTime evaluationTime = _nextEvaluationTime;

            _nextEvaluationTime =
                _nextEvaluationTime.AddDays(1);

            string testIdentifier =
                Guid.NewGuid().ToString("N");

            DetectionRule rule = _detectionService
                .GetRules()
                .Single(r =>
                    r.RuleType == testCase.RuleType);

            rule.IsEnabled = true;

            if (threshold.HasValue)
            {
                rule.Threshold = threshold.Value;
            }

            GenerateTestLogs(
                testCase,
                evaluationTime,
                testIdentifier);

            List<DetectionResult> detections =
                _detectionService.EvaluateRule(
                    rule,
                    evaluationTime);

            List<DetectionResult> matchingDetections =
                detections.Where(result =>
                    MatchesTestTarget(
                        result,
                        testCase,
                        testIdentifier))
                .ToList();

            return new DetectionTestResult
            {
                TestID = testCase.TestID,
                TestName = testCase.Name,
                RuleType = testCase.RuleType,
                Threshold = rule.Threshold,

                ExpectedDetection =
                    testCase.ExpectedDetection,

                ActualDetection =
                    matchingDetections.Count > 0,

                DetectionCount =
                    matchingDetections.Count
            };
        }

        private void GenerateTestLogs(
            DetectionTestCase testCase,
            DateTime evaluationTime,
            string testIdentifier)
        {
            for (int i = 0; i < testCase.EventCount; i++)
            {
                DateTime timestamp = evaluationTime
                    .AddSeconds(
                        -testCase.EventAgeSeconds)
                    .AddSeconds(
                        -i * testCase.EventSpacingSeconds);

                SecurityLog log = new SecurityLog
                {
                    Timestamp = timestamp,

                    Severity = SecuritySeverity.Warning,

                    Username = testIdentifier,

                    IPAddress = GetTestIPAddress(
                        testIdentifier),

                    HttpMethod = "POST",

                    RequestPath = "/Account/Login",

                    UserAgent = "SecurityMonitorTest",

                    CorrelationID =
                        $"{testIdentifier}-{i}",

                    Message = "Synthetic test event."
                };

                switch (testCase.RuleType)
                {
                    case DetectionRuleType.BruteForce:

                        log.EventType =
                            SecurityEventType.LoginFailed;

                        break;

                    case DetectionRuleType.PasswordSpraying:

                        log.EventType =
                            SecurityEventType.LoginFailed;

                        int usernameCount = Math.Max(
                            1,
                            testCase.DistinctUsernameCount);

                        log.Username =
                            $"{testIdentifier}-{i % usernameCount}";

                        break;

                    case DetectionRuleType.RepeatedAccessDenied:

                        log.EventType =
                            SecurityEventType.AccessDenied;

                        log.AccountID =
                            GetTestAccountID(testIdentifier);

                        log.RequestPath =
                            "/Admin/Dashboard";

                        log.HttpMethod = "GET";

                        break;
                }

                _securityLogRepo.CreateLog(log);
            }
        }

        private static bool MatchesTestTarget(
            DetectionResult result,
            DetectionTestCase testCase,
            string testIdentifier)
        {
            return testCase.RuleType switch
            {
                DetectionRuleType.BruteForce =>
                    result.Username == testIdentifier,

                DetectionRuleType.PasswordSpraying =>
                    result.IPAddress ==
                        GetTestIPAddress(testIdentifier),

                DetectionRuleType.RepeatedAccessDenied =>
                    result.AccountID ==
                        GetTestAccountID(testIdentifier),

                _ => false
            };
        }

        private static string GetTestIPAddress(
            string testIdentifier)
        {
            // Generate a synthetic IPv6 documentation address
            return $"2001:db8:" +
                   $"{testIdentifier.Substring(0, 4)}:" +
                   $"{testIdentifier.Substring(4, 4)}:" +
                   $"{testIdentifier.Substring(8, 4)}:" +
                   $"{testIdentifier.Substring(12, 4)}:" +
                   $"{testIdentifier.Substring(16, 4)}:" +
                   $"{testIdentifier.Substring(20, 4)}";
        }

        private static int GetTestAccountID(
            string testIdentifier)
        {
            return Convert.ToInt32(
                testIdentifier.Substring(0, 7), 16) + 1;
        }
        public List<DetectionTestCase> GetBoundaryTests()
        {
            List<DetectionTestCase> tests = new();

            foreach (DetectionRuleType ruleType
                in Enum.GetValues<DetectionRuleType>())
            {
                foreach (int count in new[] { 4, 5, 6 })
                {
                    tests.Add(new DetectionTestCase
                    {
                        TestID = $"{ruleType}-{count}",

                        Name = $"{ruleType} with {count} events",

                        RuleType = ruleType,

                        EventCount = count,

                        DistinctUsernameCount = count,

                        EventSpacingSeconds = 5,

                        ExpectedDetection = count >= 5
                    });
                }
            }

            return tests;
        }
        public List<DetectionTestResult> RunBoundaryTests()
        {
            List<DetectionTestResult> results = new();

            foreach (var testCase in GetBoundaryTests())
            {
                results.Add(RunTest(testCase, 5));
            }

            return results;
        }
        public List<DetectionTestResult> RunTimeWindowTests()
        {
            List<DetectionTestResult> results = new();

            foreach (DetectionRuleType ruleType
                in Enum.GetValues<DetectionRuleType>())
            {
                DetectionRule rule = _detectionService
                    .GetRules()
                    .Single(r => r.RuleType == ruleType);

                int windowSeconds =
                    rule.TimeWindowMinutes * 60;

                int insideSpacing =
                    (windowSeconds - 1) / 4;

                results.Add(RunTest(new DetectionTestCase
                {
                    TestID = $"{ruleType}-InsideWindow",

                    Name = "Five events inside time window",

                    RuleType = ruleType,

                    EventCount = 5,

                    DistinctUsernameCount = 5,

                    EventSpacingSeconds = insideSpacing,

                    ExpectedDetection = true
                }, 5));

                results.Add(RunTest(new DetectionTestCase
                {
                    TestID = $"{ruleType}-OutsideWindow",

                    Name = "Events spread outside time window",

                    RuleType = ruleType,

                    EventCount = 5,

                    DistinctUsernameCount = 5,

                    EventSpacingSeconds = windowSeconds,

                    ExpectedDetection = false
                }, 5));

                results.Add(RunTest(new DetectionTestCase
                {
                    TestID = $"{ruleType}-ExpiredEvents",

                    Name = "All events outside time window",

                    RuleType = ruleType,

                    EventCount = 5,

                    DistinctUsernameCount = 5,

                    EventAgeSeconds = windowSeconds + 1,

                    ExpectedDetection = false
                }, 5));
            }

            return results;
        }
        public List<DetectionTestCase> GetBruteForceEvaluationTests()
        {
            List<DetectionTestCase> tests = new();

            int[] normalEventCounts =
            {
        1, 2, 3, 5, 0
    };

            int[] attackEventCounts =
            {
        3, 5, 8, 10, 15
    };

            for (int i = 0; i < normalEventCounts.Length; i++)
            {
                tests.Add(new DetectionTestCase
                {
                    TestID = $"N{i + 1:00}",

                    Name = "Normal user activity",

                    RuleType = DetectionRuleType.BruteForce,

                    EventCount = normalEventCounts[i],

                    EventSpacingSeconds = 5,

                    ExpectedDetection = false
                });
            }

            for (int i = 0; i < attackEventCounts.Length; i++)
            {
                tests.Add(new DetectionTestCase
                {
                    TestID = $"A{i + 1:00}",

                    Name = "Simulated attack",

                    RuleType = DetectionRuleType.BruteForce,

                    EventCount = attackEventCounts[i],

                    EventSpacingSeconds = 5,

                    ExpectedDetection = true
                });
            }

            return tests;
        }
        public void EvaluateBruteForceThresholds()
        {
            int[] thresholds = { 3, 5, 10 };

            List<DetectionTestCase> testCases =
                GetBruteForceEvaluationTests();

            foreach (int threshold in thresholds)
            {
                List<DetectionTestResult> results = new();

                foreach (var testCase in testCases)
                {
                    results.Add(
                        RunTest(testCase, threshold));
                }

                int tp = results.Count(r =>
                    r.ExpectedDetection &&
                    r.ActualDetection);

                int fp = results.Count(r =>
                    !r.ExpectedDetection &&
                    r.ActualDetection);

                int tn = results.Count(r =>
                    !r.ExpectedDetection &&
                    !r.ActualDetection);

                int fn = results.Count(r =>
                    r.ExpectedDetection &&
                    !r.ActualDetection);

                double accuracy = SafeDivide(
                    tp + tn,
                    tp + tn + fp + fn);

                double precision = SafeDivide(
                    tp,
                    tp + fp);

                double recall = SafeDivide(
                    tp,
                    tp + fn);

                double f1 = SafeDivide(
                    2 * precision * recall,
                    precision + recall);

                Console.WriteLine();

                Console.WriteLine(
                    $"=== THRESHOLD: {threshold} ===");

                Console.WriteLine($"True Positives: {tp}");
                Console.WriteLine($"False Positives: {fp}");
                Console.WriteLine($"True Negatives: {tn}");
                Console.WriteLine($"False Negatives: {fn}");

                Console.WriteLine($"Accuracy: {accuracy:P1}");
                Console.WriteLine($"Precision: {precision:P1}");
                Console.WriteLine($"Recall: {recall:P1}");
                Console.WriteLine($"F1-score: {f1:P1}");
            }
        }

        private static double SafeDivide(
            double numerator,
            double denominator)
        {
            return denominator == 0
                ? 0
                : numerator / denominator;
        }
        public List<DetectionTestResult> RunPasswordSprayingTests()
        {
            List<DetectionTestCase> tests = new()
    {
        new DetectionTestCase
        {
            TestID = "PS04",
            Name = "Ten attempts against one username",
            RuleType = DetectionRuleType.PasswordSpraying,
            EventCount = 10,
            DistinctUsernameCount = 1,
            ExpectedDetection = false
        },

        new DetectionTestCase
        {
            TestID = "PS05",
            Name = "Ten attempts against four usernames",
            RuleType = DetectionRuleType.PasswordSpraying,
            EventCount = 10,
            DistinctUsernameCount = 4,
            ExpectedDetection = false
        },

        new DetectionTestCase
        {
            TestID = "PS06",
            Name = "Ten attempts against five usernames",
            RuleType = DetectionRuleType.PasswordSpraying,
            EventCount = 10,
            DistinctUsernameCount = 5,
            ExpectedDetection = true
        },

        new DetectionTestCase
        {
            TestID = "PS07",
            Name = "Twenty attempts against ten usernames",
            RuleType = DetectionRuleType.PasswordSpraying,
            EventCount = 20,
            DistinctUsernameCount = 10,
            ExpectedDetection = true
        }
    };

            return tests
                .Select(test => RunTest(test, 5))
                .ToList();
        }
    }
}