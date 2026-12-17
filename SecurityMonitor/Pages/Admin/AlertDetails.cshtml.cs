using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecurityMonitor.Models;
using SecurityMonitor.Services;
using System.ComponentModel.DataAnnotations;
using System.Security.Claims;

namespace SecurityMonitor.Pages.Admin
{
    [Authorize(Roles = "Admin")]
    [ResponseCache(
        Duration = 0,
        Location = ResponseCacheLocation.None,
        NoStore = true)]
    public class AlertDetailsModel : PageModel
    {
        private readonly SecurityAlertService _alertService;
        private readonly ILogger<AlertDetailsModel> _logger;

        public AlertDetailsModel(
            SecurityAlertService alertService,
            ILogger<AlertDetailsModel> logger)
        {
            _alertService = alertService;
            _logger = logger;
        }

        public SecurityAlert Alert { get; private set; } = new();

        public bool DataLoadFailed { get; private set; }

        [BindProperty(SupportsGet = true)]
        public int Id { get; set; }

        [BindProperty]
        public AlertStatus ExpectedStatus { get; set; }

        [BindProperty]
        [StringLength(1000)]
        public string? ResolutionNote { get; set; }

        [TempData]
        public string? SuccessMessage { get; set; }

        public bool IsClosed =>
            Alert.Status == AlertStatus.Resolved ||
            Alert.Status == AlertStatus.FalsePositive;

        public IActionResult OnGet()
        {
            if (Id <= 0)
            {
                return NotFound();
            }

            try
            {
                if (!LoadAlert())
                {
                    return NotFound();
                }

                ExpectedStatus = Alert.Status;

                ResolutionNote = Alert.ResolutionNote;

                return Page();
            }
            catch (Exception ex)
            {
                DataLoadFailed = true;

                _logger.LogError(
                    "Could not load security alert {AlertID}. " +
                    "Exception type: {ExceptionType}.",
                    Id,
                    ex.GetType().Name);

                return Page();
            }
        }

        public IActionResult OnPostStartInvestigation()
        {
            return ChangeStatus(AlertStatus.Investigating);
        }

        public IActionResult OnPostResolve()
        {
            return ChangeStatus(AlertStatus.Resolved);
        }

        public IActionResult OnPostFalsePositive()
        {
            return ChangeStatus(AlertStatus.FalsePositive);
        }

        private IActionResult ChangeStatus(
            AlertStatus newStatus)
        {
            if (Id <= 0)
            {
                return NotFound();
            }

            string? accountIdClaim =
                User.FindFirstValue(ClaimTypes.NameIdentifier);

            if (!int.TryParse(
                    accountIdClaim,
                    out int adminAccountId) ||
                adminAccountId <= 0)
            {
                return Forbid();
            }

            try
            {
                if (!LoadAlert())
                {
                    return NotFound();
                }

                if (!ModelState.IsValid)
                {
                    return Page();
                }

                if (Alert.Status != ExpectedStatus)
                {
                    ModelState.AddModelError(
                        string.Empty,
                        "The alert status has changed. " +
                        "Please refresh the page.");

                    return Page();
                }

                if (!IsValidTransition(
                        Alert.Status,
                        newStatus))
                {
                    ModelState.AddModelError(
                        string.Empty,
                        "This status transition is not allowed.");

                    return Page();
                }

                string? note = ResolutionNote?.Trim();

                bool requiresNote =
                    newStatus == AlertStatus.Resolved ||
                    newStatus == AlertStatus.FalsePositive;

                if (requiresNote &&
                    string.IsNullOrWhiteSpace(note))
                {
                    ModelState.AddModelError(
                        nameof(ResolutionNote),
                        "An investigation note is required " +
                        "when closing an alert.");

                    return Page();
                }

                bool updated =
                    _alertService.ChangeAlertStatus(
                        Id,
                        ExpectedStatus,
                        newStatus,
                        adminAccountId,
                        note);

                if (!updated)
                {
                    ModelState.AddModelError(
                        string.Empty,
                        "The alert could not be updated. " +
                        "Please refresh the page.");

                    return Page();
                }

                SuccessMessage = newStatus switch
                {
                    AlertStatus.Investigating =>
                        "Investigation started successfully.",

                    AlertStatus.Resolved =>
                        "The alert has been resolved.",

                    AlertStatus.FalsePositive =>
                        "The alert has been classified " +
                        "as a false positive.",

                    _ => "Alert updated successfully."
                };

                return RedirectToPage(
                    new { id = Id });
            }
            catch (Exception ex)
            {
                DataLoadFailed = true;

                _logger.LogError(
                    "Could not update security alert {AlertID}. " +
                    "Exception type: {ExceptionType}.",
                    Id,
                    ex.GetType().Name);

                return Page();
            }
        }

        private bool LoadAlert()
        {
            SecurityAlert? alert =
                _alertService.GetAlertById(Id);

            if (alert == null)
            {
                return false;
            }

            Alert = alert;

            return true;
        }

        private bool IsValidTransition(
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

                _ => false
            };
        }

        public string GetStatusClass(AlertStatus status)
        {
            return status switch
            {
                AlertStatus.Open =>
                    "bg-warning text-dark",

                AlertStatus.Investigating =>
                    "bg-primary",

                AlertStatus.Resolved =>
                    "bg-success",

                AlertStatus.FalsePositive =>
                    "bg-secondary",

                _ => "bg-secondary"
            };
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
                    "bg-danger",

                _ => "bg-secondary"
            };
        }

        public string FormatTimestamp(DateTime? timestamp)
        {
            return timestamp.HasValue
                ? timestamp.Value.ToString(
                    "yyyy-MM-dd HH:mm:ss") + " UTC"
                : "N/A";
        }
    }
}