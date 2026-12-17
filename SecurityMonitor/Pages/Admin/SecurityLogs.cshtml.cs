using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecurityMonitor.Models;
using SecurityMonitor.Services;
using System.ComponentModel.DataAnnotations;

namespace SecurityMonitor.Pages.Admin
{
    [Authorize(Roles = "Admin")]
    [ResponseCache(
    Duration = 0,
    Location = ResponseCacheLocation.None,
    NoStore = true)]
    public class SecurityLogsModel : PageModel
    {
        private readonly SecurityLogService _securityLogService;

        public SecurityLogsModel(
            SecurityLogService securityLogService)
        {
            _securityLogService = securityLogService;
        }

        public List<SecurityLog> Logs { get; private set; }
            = new();

        [BindProperty(SupportsGet = true)]
        public SecurityEventType? EventType { get; set; }

        [BindProperty(SupportsGet = true)]
        [StringLength(50)]
        public string? Username { get; set; }

        [BindProperty(SupportsGet = true)]
        [Range(1, 1000)]
        public int Count { get; set; } = 100;

        public string? ErrorMessage { get; private set; }

        public void OnGet()
        {
            if (EventType.HasValue &&
                !Enum.IsDefined(
                    typeof(SecurityEventType),
                    EventType.Value))
            {
                ModelState.AddModelError(
                    nameof(EventType),
                    "Invalid event type.");
            }

            if (!ModelState.IsValid)
            {
                ErrorMessage = "Invalid search filters.";
                return;
            }

            Logs = _securityLogService.GetFilteredLogs(
                EventType,
                Username,
                Count);
        }

        public string GetSeverityClass(
            SecuritySeverity severity)
        {
            return severity switch
            {
                SecuritySeverity.Information => "bg-info text-dark",

                SecuritySeverity.Warning => "bg-warning text-dark",

                SecuritySeverity.Error => "bg-danger",

                SecuritySeverity.Critical => "bg-dark",

                _ => "bg-secondary"
            };
        }
    }
}