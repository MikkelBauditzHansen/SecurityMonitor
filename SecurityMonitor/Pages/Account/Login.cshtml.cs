using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using SecurityMonitor.Services;
using System.ComponentModel.DataAnnotations;
using System.Security.Claims;

namespace SecurityMonitor.Pages.Account
{
    [AllowAnonymous]
    public class LoginModel : PageModel
    {
        private readonly AccountService _accountService;
        private readonly SecurityLogService _securityLogService;

        public LoginModel(
            AccountService accountService,
            SecurityLogService securityLogService)
        {
            _accountService = accountService;
            _securityLogService = securityLogService;
        }

        [BindProperty]
        [Required(ErrorMessage = "Username is required.")]
        [StringLength(50)]
        public string Username { get; set; } = string.Empty;

        [BindProperty]
        [Required(ErrorMessage = "Password is required.")]
        [StringLength(128)]
        [DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        [BindProperty(SupportsGet = true)]
        public string? ReturnUrl { get; set; }

        public IActionResult OnGet()
        {
            if (User.Identity?.IsAuthenticated == true)
            {
                return RedirectToPage("/Index");
            }

            return Page();
        }

        public async Task<IActionResult> OnPostAsync()
        {
            if (User.Identity?.IsAuthenticated == true)
            {
                return RedirectToPage("/Index");
            }

            // Validate form input
            if (!ModelState.IsValid)
            {
                return Page();
            }

            // Validate login credentials
            var account = _accountService.Login(Username, Password);

            if (account == null)
            {
                _securityLogService.LogLoginFailed(Username);

                ModelState.AddModelError(
                    string.Empty,
                    "Invalid username or password.");

                return Page();
            }

            // Create claims
            var claims = new List<Claim>
            {
                new Claim(
                    ClaimTypes.NameIdentifier,
                    account.AccountID.ToString()),

                new Claim(
                    ClaimTypes.Name,
                    account.Username),

                new Claim(
                    ClaimTypes.Email,
                    account.Email),

                new Claim(
                    ClaimTypes.Role,
                    account.Role)
            };

            // Create identity
            var claimsIdentity = new ClaimsIdentity(
                claims,
                CookieAuthenticationDefaults.AuthenticationScheme);

            // Create principal
            var claimsPrincipal =
                new ClaimsPrincipal(claimsIdentity);

            // Create authentication cookie
            await HttpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme, claimsPrincipal);
            _securityLogService.LogLoginSuccess(account);

            // Redirect to the originally requested page
            if (!string.IsNullOrEmpty(ReturnUrl) &&
                Url.IsLocalUrl(ReturnUrl))
            {
                return LocalRedirect(ReturnUrl);
            }

            return RedirectToPage("/Index");
        }
    }
}