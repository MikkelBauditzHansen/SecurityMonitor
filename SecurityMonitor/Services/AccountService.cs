using SecurityMonitor.Models;
using SecurityMonitor.Repo;
using System.ComponentModel.DataAnnotations;

namespace SecurityMonitor.Services
{
    public class AccountService
    {
        private readonly IAccountRepo _accountRepo;
        private readonly PasswordHasher _passwordHasher;
        private readonly PasswordPolicy _passwordPolicy;

        public AccountService(
            IAccountRepo accountRepo,
            PasswordHasher passwordHasher,
            PasswordPolicy passwordPolicy)
        {
            _accountRepo = accountRepo;
            _passwordHasher = passwordHasher;
            _passwordPolicy = passwordPolicy;
        }

        public bool CreateAccount(
            string username,
            string email,
            string password,
            string role = "User")
        {
            // Validate username
            if (string.IsNullOrWhiteSpace(username))
            {
                return false;
            }

            username = username.Trim();

            if (username.Length > 50)
            {
                return false;
            }

            // Validate email
            if (string.IsNullOrWhiteSpace(email))
            {
                return false;
            }

            email = email.Trim();

            if (email.Length > 254 ||
                !new EmailAddressAttribute().IsValid(email))
            {
                return false;
            }

            // Validate password
            if (!_passwordPolicy.IsValid(password))
            {
                return false;
            }

            // Validate role
            if (role != "Admin" && role != "User")
            {
                return false;
            }

            // Check if username already exists
            if (_accountRepo.GetAccountByUsername(username) != null)
            {
                return false;
            }

            // Check if email already exists
            if (_accountRepo.GetAccountByEmail(email) != null)
            {
                return false;
            }

            // Hash password using Argon2id
            string passwordHash =
                _passwordHasher.HashPassword(password);

            // Create account object
            Account account = new Account
            {
                Username = username,
                Email = email,
                PasswordHash = passwordHash,
                Role = role
            };

            // Save account in database
            _accountRepo.CreateAccount(account);

            return true;
        }

        public Account? Login(
            string username,
            string password)
        {
            // Validate input
            if (string.IsNullOrWhiteSpace(username) ||
                string.IsNullOrWhiteSpace(password))
            {
                return null;
            }

            username = username.Trim();

            if (username.Length > 50 ||
                password.Length > 128)
            {
                return null;
            }

            // Find account
            Account? account =
                _accountRepo.GetAccountByUsername(username);

            if (account == null)
            {
                return null;
            }

            // Verify password using Argon2id
            bool isValidPassword =
                _passwordHasher.VerifyPassword(
                    password,
                    account.PasswordHash);

            if (!isValidPassword)
            {
                return null;
            }

            // Remove password hash before returning account
            account.PasswordHash = string.Empty;

            return account;
        }
    }
}