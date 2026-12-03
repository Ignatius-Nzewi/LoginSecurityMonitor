using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Login_Security_Monitor
{
    public class InvalidLoginDataException : Exception
    {
        public InvalidLoginDataException(string message) : base(message)
        {
        }
        public InvalidLoginDataException(string message, Exception innerException) : base(message, innerException)
        {
        }
    }
}
