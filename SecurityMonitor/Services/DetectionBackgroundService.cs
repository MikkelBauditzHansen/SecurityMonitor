using Microsoft.Extensions.Options;
using SecurityMonitor.Models;
using System.Diagnostics;

namespace SecurityMonitor.Services
{
    public class DetectionBackgroundService : BackgroundService
    {
        private readonly IServiceScopeFactory _scopeFactory;

        private readonly DetectionStateService _detectionState;

        private readonly ILogger<DetectionBackgroundService> _logger;

        private readonly DetectionOptions _options;

        public DetectionBackgroundService(
            IServiceScopeFactory scopeFactory,
            DetectionStateService detectionState,
            IOptions<DetectionOptions> options,
            ILogger<DetectionBackgroundService> logger)
        {
            _scopeFactory = scopeFactory;
            _detectionState = detectionState;
            _options = options.Value;
            _logger = logger;
        }

        protected override async Task ExecuteAsync(
            CancellationToken stoppingToken)
        {
            if (_options.ScanIntervalSeconds <= 0)
            {
                throw new InvalidOperationException(
                    "Scan interval must be greater than zero.");
            }

            _logger.LogInformation(
                "Detection background service started. " +
                "Scan interval: {ScanInterval} seconds.",
                _options.ScanIntervalSeconds);

            using PeriodicTimer timer = new PeriodicTimer(
                TimeSpan.FromSeconds(
                    _options.ScanIntervalSeconds));

            try
            {
                if (!stoppingToken.IsCancellationRequested)
                {
                    RunDetectionScan();
                }

                while (await timer.WaitForNextTickAsync(
                    stoppingToken))
                {
                    if (stoppingToken.IsCancellationRequested)
                    {
                        break;
                    }

                    RunDetectionScan();
                }
            }
            catch (OperationCanceledException)
                when (stoppingToken.IsCancellationRequested)
            {
                // Normal application shutdown
            }
            finally
            {
                _logger.LogInformation(
                    "Detection background service stopped.");
            }
        }

        private void RunDetectionScan()
        {
            DateTime scanTime = DateTime.UtcNow;

            Stopwatch stopwatch = Stopwatch.StartNew();

            try
            {
                using var scope = _scopeFactory.CreateScope();

                var detectionService = scope.ServiceProvider
                    .GetRequiredService<DetectionService>();

                int evaluatedRuleCount =
                    detectionService.GetEnabledRules().Count;

                List<DetectionResult> results =
                    detectionService.EvaluateAllRules(scanTime);

                stopwatch.Stop();

                // Update temporary detection results
                _detectionState.UpdateResults(
                    scanTime,
                    evaluatedRuleCount,
                    stopwatch.ElapsedMilliseconds,
                    results);

                _logger.LogInformation(
                    "Detection scan completed. " +
                    "Rules evaluated: {RuleCount}. " +
                    "Detections: {DetectionCount}. " +
                    "Duration: {Duration} ms.",
                    evaluatedRuleCount,
                    results.Count,
                    stopwatch.ElapsedMilliseconds);

                // Process security alerts
                try
                {
                    var alertService = scope.ServiceProvider
                        .GetRequiredService<SecurityAlertService>();

                    alertService.ProcessDetectionResults(results);
                }
                catch (Exception ex)
                {
                    _logger.LogError(
                        "Alert processing failed. " +
                        "Exception type: {ExceptionType}.",
                        ex.GetType().Name);
                }
            }
            catch (Exception ex)
            {
                stopwatch.Stop();

                _detectionState.SetScanFailed(
                    scanTime,
                    stopwatch.ElapsedMilliseconds,
                    "The security detection scan failed.");

                _logger.LogError(
                    "Detection scan failed. " +
                    "Exception type: {ExceptionType}.",
                    ex.GetType().Name);
            }
        }
    }
}