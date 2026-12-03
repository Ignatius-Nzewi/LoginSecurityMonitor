using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Login_Security_Monitor
{
    /// <summary>
    /// Rule for detecting suspicious successful login attempts after multiple failed attempts.
    /// </summary>
    public class SuspiciousSuccessRule : ISecurityRule
    {
        public List<SecurityAlert> Evaluate(List<LoginAttempt> attempts)
        {
            return new List<SecurityAlert>();
        }
    }
}
