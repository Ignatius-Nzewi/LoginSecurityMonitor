using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Login_Security_Monitor
{
    /// <summary>
    /// Rule for detecting IP address flooding.
    /// </summary>
    public class IpFloodRule : ISecurityRule
    {
        public List<SecurityAlert> Evaluate(List<LoginAttempt> attempts)
        {
            List<SecurityAlert> alerts = new List<SecurityAlert>();
            // Using a dictionary to store IP addresses and their corresponding failed login attempt counts
            Dictionary<string, int> ipCounts = new Dictionary<string, int>();

            foreach (LoginAttempt attempt in attempts)
            {
                if (ipCounts.ContainsKey(attempt.IpAddress))
                {
                    ipCounts[attempt.IpAddress]++;
                }
                else
                {
                    ipCounts[attempt.IpAddress] = 1;
                }

                // after counting amount of times an ip address has been used, check if it exceeds the threshold
                // of 10 attempts


            }

            foreach (KeyValuePair<string, int> entry in ipCounts)
            {
                if (entry.Value > 10)
                {
                    SecurityAlert alert = new SecurityAlert
                    (
                        "IP Flood Rule",
                        entry.Key,
                        $"IP address {entry.Key} has exceeded the threshold of 10 attempts. Number of attempts: {entry.Value}"
                    );
                    alerts.Add(alert); 

                }
            }

            return alerts;

        }
    }
}
