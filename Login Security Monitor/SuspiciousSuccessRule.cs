using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Login_Security_Monitor
{
    /// <summary>
    /// Rule for detecting a suspicious successful login attempt after multiple failed attempts.
    /// </summary>
    public class SuspiciousSuccessRule : ISecurityRule
    {
        public List<SecurityAlert> Evaluate(List<LoginAttempt> attempts)
        {
            List<SecurityAlert> alerts = new List<SecurityAlert>();
            Dictionary<string, int> failStreaks = new Dictionary<string, int>(); // Dictionary to track the number of consecutive failed attempts for each user

            // Sort the login attempts by timestamp to ensure we are evaluating them in chronological order
            List<LoginAttempt> sortedAttempts = new List<LoginAttempt>(attempts);
            sortedAttempts.Sort();

            foreach (LoginAttempt attempt in attempts)
            {
                // Check if the login attempt is unsuccessful just to record the number of failed attempts for each user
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
                 
                }

                // If the user was successful, check if they had 3 or more failed attempts before this successful attempt
                else
                {
                    if (failStreaks.ContainsKey(attempt.Username) && failStreaks[attempt.Username] >= 3)
                    {
                        SecurityAlert alert = new SecurityAlert
                        (
                            "Suspicious Success Rule",
                            attempt.Username,
                            $"User {attempt.Username} had 3 or more failed login attempts before a successful login."
                        );
                        alerts.Add(alert);
                    }

                    failStreaks[attempt.Username] = 0; // Reset the fail streak on successful login
                }
                    
            }
            return alerts;
        }
    }
}
