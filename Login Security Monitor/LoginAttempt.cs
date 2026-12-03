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
     public class LoginAttempt : IComparable<LoginAttempt>
    {
        public string Username { get; set; }
        public DateTime Timestamp { get; set; }
        public bool IsSuccessful { get; set; }
        public string IpAddress { get; set; }

        public LoginAttempt(string username, DateTime timestamp, bool isSuccessful, string ipAddress)
        {
            Username = username;
            Timestamp = timestamp;
            IsSuccessful = isSuccessful;
            IpAddress = ipAddress;
        }


        /// Parameterless constructor for deserialization needed by newtonSoft.json downloaded earlier.
        public LoginAttempt() { }

        public override string ToString()
        {
            return $"Username: {Username}, Timestamp: {Timestamp}, IsSuccessful: {IsSuccessful}, IpAddress: {IpAddress}";
        }

        public int CompareTo(LoginAttempt other) 
        {
            if (other == null) return 1;
            return this.Timestamp.CompareTo(other.Timestamp);
           
        }
     }
}
