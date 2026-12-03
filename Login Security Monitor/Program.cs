using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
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
            JsonDataLoader dataLoader = new JsonDataLoader();
            List<LoginAttempt> attempts = dataLoader.LoadAttempts("login_data.json");

            Console.WriteLine("Total login attempts loaded: " + attempts.Count);
            Console.WriteLine();

            foreach (LoginAttempt attempt in attempts)
            {
                Console.WriteLine(attempt);
            }

            Console.WriteLine("Press enter to exit...");
            Console.ReadLine();
        }
    }
}
