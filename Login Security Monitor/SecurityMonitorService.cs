using System;
using System.Collections.Generic;
using System.Data;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Login_Security_Monitor
{
    public class SecurityMonitorService
    {
        private List<ISecurityRule> Rules;
        private List<SecurityAlert> Alerts;
        private List<LoginAttempt> Attempts; 

        public SecurityMonitorService()
        {
            Attempts = new List<LoginAttempt>();

            Alerts = new List<SecurityAlert>();

            Rules = new List<ISecurityRule>
            {
                new SuspiciousSuccessRule(),
                new ConsecutiveFailedRule(),
                new IpFloodRule()

            };

        }

        public void LoadData(string filePath = "login_data.json")
        {
            JsonDataLoader dataLoader = new JsonDataLoader();
            Attempts = dataLoader.LoadAttempts(filePath);

            Console.WriteLine($"\nLoaded {Attempts.Count} login attempts.\n");
        }
        public void DisplayAttempts()
        {
            foreach (LoginAttempt attempt in Attempts)
            {
                Console.WriteLine(attempt);
            }
        }

        public void AnalyseActivity()
        {
            Alerts.Clear();
            Logger.GetInstance().Log("Starting analysis of login attempts...");

            foreach (ISecurityRule rule in Rules)
            {
                List<SecurityAlert> alert_triggered = rule.Evaluate(Attempts);
                Alerts.AddRange(alert_triggered);

            }
            Logger.GetInstance().Log($"Security analysis complete. Total alerts triggered: {Alerts.Count}");
        }


        public void DisplayReport()
        {
            Console.WriteLine("-------------------------");
            Console.WriteLine("Security Analysis Report");
            Console.WriteLine("------------------------- \n");

            if (Alerts.Count == 0)
            {
                  
                Console.WriteLine("No security alerts triggered today.");
            }
            else
            {
                foreach (SecurityAlert alert in Alerts)
                {
                    
                    Console.WriteLine(alert);
                    Logger.GetInstance().Log($"Alert triggered: {alert}");
                }
            }
        }

        public void ManualSortByName()
        {
            int n = Attempts.Count;
            for (int i = 0; i < n - 1; i++)
            {
                for (int j = 0; j < n - i - 1; j++)
                {

                    // Compare usernames and swap if necessary
                    if (string.Compare(Attempts[j].Username, Attempts[j + 1].Username, StringComparison.OrdinalIgnoreCase) > 0)
                    {
                        // Swap
                        var temp = Attempts[j];
                        Attempts[j] = Attempts[j + 1];
                        Attempts[j + 1] = temp;
                    }
                }

            }
            Logger.GetInstance().Log("Login attempts sorted by username using Bubble Sort.");
        }

        public List<LoginAttempt> BinarySearchByUsername(string wantedUsername)
        {
            List<LoginAttempt> TargetMatches = new List<LoginAttempt>();

            // Ensure the list is sorted by username before performing binary search
            ManualSortByName();

            int low = 0;
            int high = Attempts.Count - 1;

            while (low <= high)
            {
                int mid = (low + high) / 2;
                int comparison = string.Compare(Attempts[mid].Username, wantedUsername, StringComparison.OrdinalIgnoreCase);

                if (comparison == 0)
                {
                    int left = mid;

                    while (left > 0 && string.Equals(Attempts[left - 1].Username, wantedUsername, StringComparison.OrdinalIgnoreCase))
                    {
                        left--;
                    }

                    int right = mid;
                    while (right < Attempts.Count - 1 && string.Equals(Attempts[right + 1].Username, wantedUsername, StringComparison.OrdinalIgnoreCase))
                    {
                        right++;
                    }

                    for (int i = left; i <= right; i++)
                    {
                        TargetMatches.Add(Attempts[i]);
                    }
                    break;
                }

                else if (comparison < 0)
                {
                    low = mid + 1;
                }
                else
                {
                    high = mid - 1;
                }
            }
            return TargetMatches;
        }

        public List<LoginAttempt> LinearSearchByIp(string targetIp)
        {
            List<LoginAttempt> TargetMatches = new List<LoginAttempt>();

            foreach (LoginAttempt attempt in Attempts)
            {
                if (attempt.IpAddress == targetIp)
                {
                    TargetMatches.Add(attempt);
                }
            }

            Logger.GetInstance().Log($"Linear search completed for IP address: {targetIp}. Matches found: {TargetMatches.Count}");
            return TargetMatches;
        }
    }
}
