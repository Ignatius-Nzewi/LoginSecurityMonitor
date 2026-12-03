using System;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;


namespace Login_Security_Monitor
{
    public class Logger
    {
        private static Logger instance;
        private readonly string logFilePath = "activity_log.txt";

        private Logger ()
        { 
        }
        
        public static Logger GetInstance()
        {
            if (instance == null)
            {
                instance = new Logger();
            }
            return instance;

        }

        public void Log (string message)
        {
            string logEntry = $"[{DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss")}] {message}";
        

            try
            {
                // AppendAllText adds a new line to the bottom of log.txt without erasing previous runs
                File.AppendAllText(logFilePath, logEntry + Environment.NewLine);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Error writing to log file: {ex.Message}");
            }
            
        }
    }
}
