using Microsoft.VisualStudio.TestTools.UnitTesting;
using System;
using Login_Security_Monitor;
using System.Collections.Generic;

namespace LoginSecurityMonitor.Tests
{
    [TestClass]
    public class UnitTest1
    {
        [TestMethod]
        public void ConsecutiveFailedRule_TriggersAlert_OnThreeFailures()
        {
            ConsecutiveFailedRule rule = new ConsecutiveFailedRule();
            List<LoginAttempt> attempt = new List<LoginAttempt>
            {
                new LoginAttempt("jsmith", DateTime.Now, false, "10.0.0.1"),
                new LoginAttempt("jsmith", DateTime.Now.AddMinutes(1), false, "10.0.0.1"),
                new LoginAttempt("jsmith", DateTime.Now.AddMinutes(2), false, "10.0.0.1")
            };

            List<SecurityAlert> alerts = rule.Evaluate(attempt);

            Assert.AreEqual(1, alerts.Count);
            Assert.AreEqual("jsmith", alerts[0].Target);
        }

        [TestMethod]
        public void ConsecutiveFailedRule_DoesNotTrigger_WhenSuccessBreaksStreak()
        {
            ConsecutiveFailedRule rule = new ConsecutiveFailedRule();
            List<LoginAttempt> attempt = new List<LoginAttempt>
            {
               new LoginAttempt("jsmith", DateTime.Now, false, "10.0.0.1"),
               new LoginAttempt("jsmith", DateTime.Now.AddMinutes(1), false, "10.0.0.1"),
               new LoginAttempt("jsmith", DateTime.Now.AddMinutes(2), true, "10.0.0.1"),
               new LoginAttempt("jsmith", DateTime.Now.AddMinutes(3), false, "10.0.0.1"),
               new LoginAttempt("jsmith", DateTime.Now.AddMinutes(4), false, "10.0.0.1")
            };

            List<SecurityAlert> alerts = rule.Evaluate(attempt);

            Assert.AreEqual(0, alerts.Count);
        }

        [TestMethod]
        public void SuspiciousSuccessRule_TriggersAlert_WhenSuccessFollowsThreeFailures()
        {
            SuspiciousSuccessRule rule = new SuspiciousSuccessRule();
            List<LoginAttempt> attempt = new List<LoginAttempt>
            {
                new LoginAttempt("admin", DateTime.Now, false, "192.168.1.10"),
                new LoginAttempt("admin", DateTime.Now.AddMinutes(1), false, "192.168.1.10"),
                new LoginAttempt("admin", DateTime.Now.AddMinutes(2), false, "192.168.1.10"),
                new LoginAttempt("admin", DateTime.Now.AddMinutes(3), true, "192.168.1.10")
            };

            List<SecurityAlert> alerts = rule.Evaluate(attempt);

            Assert.AreEqual(1, alerts.Count);
            Assert.AreEqual("admin", alerts[0].Target);
        }

        [TestMethod]

        public void IPFloodRule_TriggersAlert_WhenMoreThanTenAttemptsFromSameIP()
        {
            IpFloodRule rule = new IpFloodRule();
            List<LoginAttempt> attempt = new List<LoginAttempt>();
            for (int i = 0; i < 11; i++)
            {
                attempt.Add(new LoginAttempt($"user{i}", DateTime.Now.AddSeconds(i), false, "192.168.1.10"));
            }

            List<SecurityAlert> alerts = rule.Evaluate(attempt);

            Assert.AreEqual(1, alerts.Count);
            Assert.AreEqual("192.168.1.10", alerts[0].Target);

        }

        [TestMethod]
        public void JsonDataLoader_ReturnsEmptyList_WhenFileIsMissing()
        {
            JsonDataLoader loader = new JsonDataLoader();

            List<LoginAttempt> attempts = loader.LoadAttempts("does_not_exist.json");

            Assert.AreEqual(0, attempts.Count);
            
        }

        [TestMethod]

        public void SecurityMonitorService_BinaryAndLinearSearch_ReturnExpectedMatches()
        {
            string tempfilePath = "unit_test_data.json";
            System.IO.File.WriteAllText(tempfilePath, @"[
                { ""Username"": ""zack"", ""Timestamp"": ""2026-06-01T10:00:00Z"", ""IpAddress"": ""10.0.0.5"", ""IsSuccessful"": true },
                { ""Username"": ""adam"", ""Timestamp"": ""2026-06-01T10:01:00Z"", ""IpAddress"": ""10.0.0.5"", ""IsSuccessful"": false },
                { ""Username"": ""adam"", ""Timestamp"": ""2026-06-01T10:02:00Z"", ""IpAddress"": ""10.0.0.9"", ""IsSuccessful"": true }
            ]");

            SecurityMonitorService service = new SecurityMonitorService();
            service.LoadData(tempfilePath);

            
            List<LoginAttempt> userMatches = service.BinarySearchByUsername("adam");
            List<LoginAttempt> ipMatches = service.LinearSearchByIp("10.0.0.5");

            System.IO.File.Delete(tempfilePath);

            Assert.AreEqual(2, userMatches.Count);
            Assert.AreEqual(2, ipMatches.Count);


        }
    }
}
