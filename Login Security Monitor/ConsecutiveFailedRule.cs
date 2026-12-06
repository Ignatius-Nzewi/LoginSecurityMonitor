using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Login_Security_Monitor
{
    /// <summary>
    /// Rule for detecting consecutive failed login attempts.
    /// </summary>
    public class ConsecutiveFailedRule : ISecurityRule
    {
        public List<SecurityAlert> Evaluate(List<LoginAttempt> attempts)
        {
            List<SecurityAlert> alerts = new List<SecurityAlert>();
            Dictionary<string, int> failStreaks = new Dictionary<string, int>(); // Dictionary to track the number of consecutive failed attempts for each user
            List<string> alertedUsers = new List<string>(); // List to track users who have already triggered an alert and prevent duplicate alerts

            // Sort the login attempts by timestamp to ensure we are evaluating them in chronological order
            List<LoginAttempt> sortedAttempts = new List<LoginAttempt>(attempts);
            sortedAttempts.Sort();
            

            foreach (LoginAttempt attempt in sortedAttempts)
            {
                if (!attempt.IsSuccessful)
                {
                    if (failStreaks.ContainsKey(attempt.Username))
                    {
                        failStreaks[attempt.Username]++;
                    }
                    else
                    {
                        failStreaks[attempt.Username] = 1;
                    }

                    if (failStreaks[attempt.Username] >= 3 && !alertedUsers.Contains(attempt.Username))
                    {
                        SecurityAlert alert = new SecurityAlert
                        (
                            "Consecutive Failed Rule",
                            attempt.Username,
                            $"User {attempt.Username} has failed to login 3 or more times consecutively."
                        );
                        alerts.Add(alert);
                        alertedUsers.Add(attempt.Username);
                    }
                }
                else
                {
                    failStreaks[attempt.Username] = 0; // Reset the fail streak on successful login
                }
            }
            return alerts;
        }

    }
}
