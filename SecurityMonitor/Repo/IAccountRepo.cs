using SecurityMonitor.Models;

namespace SecurityMonitor.Repo
{
    public interface IAccountRepo
    {
        Account? GetAccountById(int id);

        Account? GetAccountByUsername(string username);

        Account? GetAccountByEmail(string email);

        void CreateAccount(Account account);
    }
}