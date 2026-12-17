using SecurityMonitor.Models;

namespace SecurityMonitor.Repo
{
    public interface ISecurityLogRepo
    {
        void CreateLog(SecurityLog log);

        List<SecurityLog> GetRecentLogs(int count = 100);

        List<SecurityLog> GetLogsByEventType(
            SecurityEventType eventType);

        List<SecurityLog> GetLogsByTimeRange(
            DateTime from,
            DateTime to);

        List<SecurityLog> GetLogsByUsername(
            string username);
        List<SecurityLog> GetFilteredLogs(
            SecurityEventType? eventType = null,
            string? username = null,
            int count = 100);

        SecurityStatistics GetStatistics();

        List<DailySecurityActivity> GetDailyActivity(
            DateTime from,
            DateTime to);
        List<SecurityEventGroup> GetFailedLoginsByUsername(
            DateTime from,
            DateTime to,
            int threshold);

        List<SecurityEventGroup> GetFailedLoginsByIPAddress(
            DateTime from,
            DateTime to,
            int threshold);

        List<SecurityEventGroup> GetAccessDeniedByAccount(
            DateTime from,
            DateTime to,
            int threshold);
    }
}