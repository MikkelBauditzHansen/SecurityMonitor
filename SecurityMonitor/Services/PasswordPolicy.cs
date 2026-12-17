namespace SecurityMonitor.Services
{
    public class PasswordPolicy
    {
        public bool IsValid(string password)
        {
            if (string.IsNullOrWhiteSpace(password))
            {
                return false;
            }

            if (password.Length < 8 || password.Length > 128)
            {
                return false;
            }

            if (!password.Any(char.IsUpper))
            {
                return false;
            }

            if (!password.Any(char.IsLower))
            {
                return false;
            }

            if (!password.Any(char.IsDigit))
            {
                return false;
            }

            if (!password.Any(c =>
                char.IsPunctuation(c) || char.IsSymbol(c)))
            {
                return false;
            }

            return true;
        }
    }
}