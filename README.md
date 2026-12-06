# Login Security Monitor

A C# console-based security log analysis tool built using Object-Oriented Programming (OOP) principles and design patterns. The application collects authentication records from JSON, evaluates them against in-built threat-detection rules, logs system activities, and supports searching and sorting login records.

## Key Features & Architecture

* **Singleton Pattern (`Logger`):** Thread-safe single instance responsible for recording system events, alerts, and exceptions to a persistent log file.
* **Strategy Pattern & Polymorphism (`ISecurityRule`):** Decouples threat detection from the main service engine, allowing new rules to be added without modifying existing code:
  * `ConsecutiveFailedRule`: Flags users with 3 or more consecutive failed login attempts in chronological order (`IComparable<LoginAttempt>`).
  * `SuspiciousSuccessRule`: Flags a successful login immediately following 3 or more consecutive failed attempts.
  * `IpFloodRule`: Flags any IP address exceeding 10 total login attempts.
* **Encapsulation & Custom Exception Handling (`SecurityMonitorService`, `JsonDataLoader`, `InvalidLoginDataException`):** Protects internal collections behind controlled public methods and gracefully handles missing files, malformed JSON, and invalid user menu inputs without crashing.
* **Searching & Sorting Algorithms:**
  * **Bubble Sort ($O(N^2)$):** Manually orders login attempts alphabetically by username (`ManualSortByName`).
  * **Binary Search ($O(\log N)$):** Efficiently retrieves all attempts matching a target username on sorted data (`BinarySearchByUsername`).
  * **Linear Search ($O(N)$):** Scans records sequentially to retrieve all attempts originating from a target IP address (`LinearSearchByIp`).

## Prerequisites

* Windows OS with **Visual Studio 2022** (or newer)
* **.NET Framework 4.7.2**
* `Newtonsoft.Json` NuGet package (automatically restored on build)

## How to Run the Application

1. Clone or extract the repository and open `Login Security Monitor.sln` in Visual Studio.
2. Ensure `login_data.json` is set to **Copy to Output Directory: Copy always** (already configured in the project as it ensures Visual Studio copies the JSON file into the bin\Debug output folder next to the compiled executable on every build).
3. Press **Start (`F5`)** or **Ctrl + F5** to launch the console application.
4. Use the numbered menu (`1–5`) to:
   * **1:** Load login records from `login_data.json`
   * **2:** Run all security rules and display the threat analysis report
   * **3:** Search login attempts by username (Binary Search)
   * **4:** Search login attempts by IP address (Linear Search)
   * **5:** Exit the application

## Running Automated Unit Tests

1. Open **Test > Test Explorer** in Visual Studio.
2. Click **Run All Tests** to execute the 6 MSTest unit tests in `LoginSecurityMonitor.Tests` covering rule triggers, streak resets, missing-file error handling, and search accuracy.
