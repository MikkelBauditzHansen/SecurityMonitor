using SecurityMonitor.Models;

namespace SecurityMonitor.Repo
{
    public interface ISecurityAlertRepo
    {
        int CreateAlert(SecurityAlert alert);

        SecurityAlert? GetAlertById(int id);

        List<SecurityAlert> GetRecentAlerts(
            int count = 100);

        List<SecurityAlert> GetFilteredAlerts(
            AlertStatus? status = null,
            DetectionRuleType? ruleType = null,
            int count = 100);

        SecurityAlert? GetLatestAlertByDeduplicationKey(
            string deduplicationKey);

        bool UpdateDetectionInformation(
            SecurityAlert alert);

        bool UpdateAlertStatus(
            int alertId,
            AlertStatus expectedStatus,
            AlertStatus newStatus,
            int reviewedByAccountId,
            DateTime reviewedAt,
            string? resolutionNote);

        AlertStatistics GetStatistics();
        AlertProcessingResult ProcessAlert(
            SecurityAlert alert,
            int cooldownMinutes);
    }
}