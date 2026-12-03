using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Login_Security_Monitor
{
    /// <summary>
    /// Interface that ensures all members of the security rules implement evaluate method.
    /// </summary>
    public interface ISecurityRule
    {
        List<SecurityAlert> Evaluate(List<LoginAttempt> attempts);
    }
}
