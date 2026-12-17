using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using System.Security.Claims;

namespace SecurityMonitor.Pages.Account
{
    [Authorize]
    public class MyProfileModel : PageModel
    {
        public string AccountID { get; private set; } = string.Empty;
        public string Username { get; private set; } = string.Empty;
        public string Email { get; private set; } = string.Empty;
        public string Role { get; private set; } = string.Empty;

        public void OnGet()
        {
            AccountID = User.FindFirstValue(
                ClaimTypes.NameIdentifier) ?? string.Empty;

            Username = User.FindFirstValue(
                ClaimTypes.Name) ?? string.Empty;

            Email = User.FindFirstValue(
                ClaimTypes.Email) ?? string.Empty;

            Role = User.FindFirstValue(
                ClaimTypes.Role) ?? string.Empty;
        }
    }
}