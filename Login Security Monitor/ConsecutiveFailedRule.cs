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
            Dictionary<string, int> failStreaks = new Dictionary<string, int>();
            List<string> alertedUsers = new List<string>();


            return new List<SecurityAlert>();
        }

    }
}
