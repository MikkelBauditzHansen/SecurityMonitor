using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecurityMonitor.Services;
using System.Security.Claims;

namespace SecurityMonitor.Pages.Account
{
    [Authorize]
    public class LogoutModel : PageModel
    {
        private readonly SecurityLogService _securityLogService;

        public LogoutModel(
            SecurityLogService securityLogService)
        {
            _securityLogService = securityLogService;
        }

        public IActionResult OnGet()
        {
            return RedirectToPage("/Index");
        }

        public async Task<IActionResult> OnPostAsync()
        {
            // Retrieve user identity before logout
            string? accountIdClaim =
                User.FindFirstValue(
                    ClaimTypes.NameIdentifier);

            string? username =
                User.FindFirstValue(ClaimTypes.Name);

            bool hasAccountId = int.TryParse(
                accountIdClaim, out int accountId);

            // Sign out
            await HttpContext.SignOutAsync(
                CookieAuthenticationDefaults.AuthenticationScheme);

            // Security logging: Logout
            if (hasAccountId &&
                !string.IsNullOrWhiteSpace(username))
            {
                _securityLogService.LogLogout(
                    accountId, username);
            }

            return RedirectToPage("/Index");
        }
    }
}