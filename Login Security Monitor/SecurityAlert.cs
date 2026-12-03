using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Login_Security_Monitor
{
    /// <summary>
    /// 
    /// </summary>
    public class SecurityAlert
    {
        public string RuleTriggered { get; set; }
        public string Target { get; set; }
        public string Reason { get; set; }

        public SecurityAlert(string ruleTriggered, string target, string reason)
        {
            RuleTriggered = ruleTriggered;
            Target = target;
            Reason = reason;
        }

        public override string ToString()
        {
            return $"RuleTriggered: {RuleTriggered}, Target: {Target}, Reason: {Reason}"; 
        }
    }
}
