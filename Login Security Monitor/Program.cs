using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Login_Security_Monitor
{
    /// <summary>
    /// Login Security Monitor 
    /// </summary>
    internal class Program
    {
        static void Main(string[] args)
        {
            SecurityMonitorService securityMonitor = new SecurityMonitorService();

            bool isRunning = true;

            while (isRunning)
            {
                Console.WriteLine("\n-------------------------------------");
                Console.WriteLine("         LOGIN SECURITY MONITOR");
                Console.WriteLine("-------------------------------------");
                Console.WriteLine("--------------USER MENU---------------- ");
                Console.WriteLine("1. Load login attempts from JSON file");
                Console.WriteLine("2. Analyse security threats and generate report");
                Console.WriteLine("3. Search attempts by username (Binary Search)");
                Console.WriteLine("4. Search attempts by IP address (Linear Search)");
                Console.WriteLine("5. Exit");

                Console.Write("\nEnter your choice (1-5): ");
                string choice = Console.ReadLine();

                switch (choice)
                {
                    case "1":
                        securityMonitor.LoadData("login_data.json");
                        securityMonitor.DisplayAttempts();
                        break;

                    case "2":
                        securityMonitor.AnalyseActivity();
                        securityMonitor.DisplayReport();
                        break;

                    case "3":
                        Console.Write("Enter the username to search for: ");
                        string username = Console.ReadLine();
                        if (string.IsNullOrWhiteSpace(username))
                        {
                            Console.WriteLine("Username cannot be empty. Please try again.");
                            break;
                        }
                        List<LoginAttempt> results = securityMonitor.BinarySearchByUsername(username.Trim());
                        Console.WriteLine($"\nFound {results.Count} login attempts for username '{username}':");
                        foreach (LoginAttempt attempt in results)
                        {
                            Console.WriteLine(attempt);
                        }
                        break;

                    case "4":
                        Console.Write("Enter the IP address to search for: ");
                        string ipAddress = Console.ReadLine();
                        if (string.IsNullOrWhiteSpace(ipAddress))
                        {
                            Console.WriteLine("IP address cannot be empty. Please try again.");
                            break;
                        }
                        List<LoginAttempt> ipResults = securityMonitor.LinearSearchByIp(ipAddress.Trim());
                        Console.WriteLine($"\nFound {ipResults.Count} login attempts for IP address '{ipAddress}':");
                        foreach (LoginAttempt attempt in ipResults)
                        {
                            Console.WriteLine(attempt);
                        }
                        break;

                    case "5":

                        isRunning = false;
                        Console.WriteLine("Exiting the application. Goodbye!");
                        break;

                    default:
                        Console.WriteLine("Invalid choice. Please enter a number between 1 and 5.");
                        break;
                }
            }
        }
    }
}
