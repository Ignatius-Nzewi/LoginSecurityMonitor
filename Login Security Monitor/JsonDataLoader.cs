using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Newtonsoft.Json;
using System.IO;

namespace Login_Security_Monitor
{
    /// <summary>
    /// Class in charge of loading the attempts and data from login_data.json, turn it into a list 
    /// and log it using the logger
    /// </summary>
    public class JsonDataLoader
    {
        public List<LoginAttempt> LoadAttempts (string filepath)
        {
            try
            {
                // if the file does not exist throw the error message immediately
                if (!File.Exists(filepath)){
                    throw new FileNotFoundException($"The file '{filepath}' was not found.");
                }

                string jsonContent = File.ReadAllText(filepath);
                List<LoginAttempt> attempts = JsonConvert.DeserializeObject<List<LoginAttempt>>(jsonContent);

                // check if there are any empty spaces or invalid data in the created scenarios in the json file
                if (attempts == null || attempts.Count == 0)
                {
                    throw new InvalidLoginDataException("The login data is empty or invalid.");
                }

                Logger.GetInstance().Log($"Login attempts loaded successfully. Count = {attempts.Count}");
                return attempts;

            }
            // Catch the FileNotFoundException for missing file scenarios and logs it
            catch (FileNotFoundException ex)
            {
                Console.WriteLine($"File not found!");
                Logger.GetInstance().Log("File Error: " + ex.Message);
            }

            // Catch the JsonException for any issues during deserialization and logs it
            catch (JsonException ex)
            {
                Console.WriteLine($"Error with JSON file!");
                Logger.GetInstance().Log("File Error: " + ex.Message);
            }

            // Catch the custom exception for invalid login data and ogs it
            catch (InvalidLoginDataException ex)
            {
                Console.WriteLine($"Invalid login data!");
                Logger.GetInstance().Log("File Error: " + ex.Message);
            }

            // To catch any other unexpected errors that may occur during file reading or deserialization and logs it
            catch (Exception ex)
            {
                Console.WriteLine($"An unexpected error occurred: {ex.Message}");
                Logger.GetInstance().Log("File Error: " + ex.Message);
            }

            return new List<LoginAttempt>(); // Return an empty list in case of any error
        }
    }
}
