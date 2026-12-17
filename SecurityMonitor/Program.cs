using Microsoft.Data.SqlClient;
using SecurityMonitor.Repo;
using SecurityMonitor.Models;
using SecurityMonitor.Services;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Options;
namespace SecurityMonitor
{
    public class Program
    {
        public static void Main(string[] args)
        { //test
            var builder = WebApplication.CreateBuilder(args);

            // Add services to the container.
            builder.Services.AddRazorPages();
            builder.Services.AddHttpContextAccessor();
            // Add database connection
            builder.Services.AddScoped<IAccountRepo, AccountRepo>();
            builder.Services.AddScoped<ISecurityLogRepo, SecurityLogRepo>();
            builder.Services.AddScoped<ISecurityAlertRepo, SecurityAlertRepo>();
            // Add application services
            builder.Services.AddScoped<AccountService>();
            builder.Services.AddScoped<PasswordHasher>();
            builder.Services.AddScoped<PasswordPolicy>();
            builder.Services.AddScoped<SecurityLogService>();
            builder.Services.AddScoped<DetectionService>();
            builder.Services.AddSingleton<DetectionStateService>();
            builder.Services.AddHostedService<DetectionBackgroundService>();
            builder.Services.AddScoped<SecurityAlertService>();
            // Configure detection options from appsettings.json
            builder.Services.Configure<DetectionOptions>(builder.Configuration.GetSection("Detection"));
            builder.Services.Configure<AlertOptions>(builder.Configuration.GetSection("Alerting"));
            // Authentication
            builder.Services.AddAuthentication(
                CookieAuthenticationDefaults.AuthenticationScheme)
                .AddCookie(options =>
                {
                    options.LoginPath = "/Account/Login";

                    options.AccessDeniedPath = "/Account/AccessDenied";

                    options.Cookie.Name = "SecurityMonitor.Auth";

                    options.Cookie.HttpOnly = true;

                    options.Cookie.SecurePolicy =
                        CookieSecurePolicy.Always;

                    options.Cookie.SameSite = SameSiteMode.Lax;

                    options.ExpireTimeSpan = TimeSpan.FromMinutes(30);

                    options.SlidingExpiration = true;

                    options.Events.OnRedirectToLogin = context =>
                    {
                        var securityLogService = context.HttpContext
                            .RequestServices
                            .GetRequiredService<SecurityLogService>();

                        securityLogService.LogAuthenticationRequired();

                        context.Response.Redirect(context.RedirectUri);

                        return Task.CompletedTask;
                    };

                    options.Events.OnRedirectToAccessDenied = context =>
                    {
                        var securityLogService = context.HttpContext
                            .RequestServices
                            .GetRequiredService<SecurityLogService>();

                        securityLogService.LogAccessDenied();

                        context.Response.Redirect(context.RedirectUri);

                        return Task.CompletedTask;
                    };
                });

            // Authorization
            builder.Services.AddAuthorization();
            var app = builder.Build();
            //// Temporary detection tests
            //if (app.Environment.IsDevelopment())
            //{
            //    string testConnectionString =
            //        builder.Configuration.GetConnectionString("TestConnection")
            //        ?? throw new InvalidOperationException(
            //            "TestConnection is missing.");

            //    // Verify that we are using the test database
            //    using (var connection = new SqlConnection(testConnectionString))
            //    {
            //        connection.Open();

            //        if (connection.Database != "SecurityMonitorTestDB")
            //        {
            //            throw new InvalidOperationException(
            //                "Tests must use SecurityMonitorTestDB.");
            //        }
            //    }

            //    // Configure repositories to use the test database
            //    var testConfiguration = new ConfigurationBuilder()
            //        .AddInMemoryCollection(
            //            new Dictionary<string, string?>
            //            {
            //                ["ConnectionStrings:DefaultConnection"] =
            //                    testConnectionString
            //            })
            //        .Build();

            //    // Create repository
            //    var securityLogRepo =
            //        new SecurityLogRepo(testConfiguration);

            //    // Retrieve existing detection configuration
            //    var detectionOptions = app.Services
            //        .GetRequiredService<IOptions<DetectionOptions>>();

            //    var logger = app.Services
            //        .GetRequiredService<ILogger<DetectionService>>();

            //    // Create detection service
            //    var detectionService = new DetectionService(
            //        securityLogRepo,
            //        detectionOptions,
            //        logger);

            //    // Create repositories using the test database
            //    var securityAlertRepo =
            //        new SecurityAlertRepo(testConfiguration);

            //    var accountRepo =
            //        new AccountRepo(testConfiguration);

            //    // Configure alerting for the experiment
            //    var alertOptions = Options.Create(new AlertOptions
            //    {
            //        IsEnabled = true,
            //        CooldownMinutes = 5
            //    });

            //    var alertLogger = app.Services
            //        .GetRequiredService<ILogger<SecurityAlertService>>();

            //    // Create the existing alert service
            //    var securityAlertService = new SecurityAlertService(
            //        securityAlertRepo,
            //        accountRepo,
            //        alertOptions,
            //        alertLogger);

            //    // Create the test service
            //    var securityAlertTestService =
            //        new SecurityAlertTestService(
            //            securityLogRepo,
            //            securityAlertRepo,
            //            detectionService,
            //            securityAlertService);

            //    // Run the experiment
            //    securityAlertTestService.RunCooldownTests(
            //    accountRepo,
            //    alertLogger);
            //}
            // Seed the database with initial accounts
            //if (app.Environment.IsDevelopment())
            //{
            //    using var scope = app.Services.CreateScope();

            //    var accountService = scope.ServiceProvider
            //        .GetRequiredService<AccountService>();

            //    // Create administrator
            //    bool adminCreated = accountService.CreateAccount(
            //        "admin",
            //        "admin@example.com",
            //        "AdminTest123!",
            //        "Admin");

            //    // Create regular user
            //    bool userCreated = accountService.CreateAccount(
            //        "user",
            //        "user@example.com",
            //        "UserTest123!",
            //        "User");

            //    Console.WriteLine($"Admin created: {adminCreated}");
            //    Console.WriteLine($"User created: {userCreated}");
            //}

            // Configure the HTTP request pipeline.
            if (!app.Environment.IsDevelopment())
            {
                app.UseExceptionHandler("/Error");
                // The default HSTS value is 30 days. You may want to change this for production scenarios, see https://aka.ms/aspnetcore-hsts.
                app.UseHsts();
            }

            app.UseHttpsRedirection();

            app.UseRouting();

            app.UseAuthentication();
            app.UseAuthorization();

            app.MapStaticAssets();
            app.MapRazorPages()
               .WithStaticAssets();

            app.Run();
        }
    }
}
