using Microsoft.AspNetCore.Mvc.RazorPages;

namespace SecurityMonitor.Pages.Account
{
    public class AccessDeniedModel : PageModel
    {
        public void OnGet()
        {
            Response.StatusCode = 403;
        }
    }
}