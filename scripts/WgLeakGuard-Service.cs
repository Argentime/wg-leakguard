// Служба WG-LeakGuard: запускает фоновые скрипты защиты вместо планировщика заданий.
//
// Зачем: при включённом энергосбережении Windows 11 планировщик не запускает задачи от SYSTEM —
// они висят в очереди (Queued) до подключения зарядки. Службы при этом работают как обычно.
//
// Что делает (команды — в service.conf рядом с exe, его пишет Enable):
//   watchdog  — сторож туннеля (WgLeakGuard-Watchdog.ps1): работает постоянно, после выхода
//               запускается снова через минуту;
//   network   — реакция на смену сети (WgLeakGuard-OnNetwork.ps1): при событиях 10000/10001
//               журнала NetworkProfile и запуске/остановке туннеля (событие 7036 службы
//               «WireGuard Tunnel: …») — как прежняя задача; а также после выхода из сна и при
//               старте службы. События во время работы скрипта сливаются в один повторный запуск;
//   endpoint  — адреса VPN-сервера в hosts (Update-WgEndpointHosts.ps1): при старте и каждые
//               15 минут.
// Пока защита выключена (нет state.json), скрипты не запускаются.
// Журнал: C:\ProgramData\WG-LeakGuard\service.log
//
// Собирается в Enable встроенным компилятором .NET Framework 4 (Add-Type) — поэтому только C# 5:
// без $"...", ?., nameof и т.п. Enable пересобирает exe, только если этот файл изменился:
// Smart App Control проверяет каждый новый неподписанный exe в облаке и первый запуск может
// заблокировать. Процессом службы не может быть powershell.exe: без консоли (а у служб её нет)
// он завершается, не выполнив скрипт.
//
// Для проверки без установки: WgLeakGuardService.exe /console [/config:<файл>] [/statedir:<папка>]

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using System.Text;
using System.Threading;

namespace WgLeakGuard
{
    public class GuardService : ServiceBase
    {
        public const string Name = "WgLeakGuard";

        const int WatchdogRestartSec = 60;      // пауза перед повторным запуском сторожа
        const int NoStateCheckSec = 30;         // как часто проверять, не включили ли защиту
        const int NetworkTimeoutSec = 180;      // как ExecutionTimeLimit прежней задачи
        const int EndpointTimeoutSec = 120;
        const int EndpointEveryMin = 15;
        const int FirstNetworkRunSec = 10;      // первый запуск реакции на сеть после старта
        const int FirstEndpointRunSec = 5;

        readonly string configFile;
        readonly string stateDir;
        readonly string stateFile;
        readonly string logFile;
        readonly string powerShell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");

        readonly ManualResetEvent stopping = new ManualResetEvent(false);
        readonly AutoResetEvent networkSignal = new AutoResetEvent(false);
        readonly object logLock = new object();
        readonly object procLock = new object();
        readonly List<Process> running = new List<Process>();
        readonly List<Thread> threads = new List<Thread>();
        EventLogWatcher watcher;
        EventLogWatcher tunnelWatcher;
        bool addressFallback;

        public GuardService(string configFile, string stateDir)
        {
            ServiceName = Name;
            CanStop = true;
            CanShutdown = true;
            CanHandlePowerEvent = true;
            AutoLog = false;
            this.configFile = configFile;
            this.stateDir = stateDir;
            stateFile = Path.Combine(stateDir, "state.json");
            logFile = Path.Combine(stateDir, "service.log");
        }

        // ------------------------------------------------------------------ запуск и остановка
        protected override void OnStart(string[] args) { StartWork(); }
        protected override void OnStop() { StopWork(); }
        protected override void OnShutdown() { StopWork(); }

        protected override bool OnPowerEvent(PowerBroadcastStatus status)
        {
            if (status == PowerBroadcastStatus.ResumeSuspend || status == PowerBroadcastStatus.ResumeAutomatic)
            {
                Log("Компьютер проснулся — проверяю сеть.");
                networkSignal.Set();
            }
            return true;
        }

        public void StartWork()
        {
            Log("Служба запущена.");
            StartThread("watchdog", WatchdogLoop);
            StartThread("network", NetworkLoop);
            StartThread("endpoint", EndpointLoop);
            StartNetworkEvents();
        }

        public void StopWork()
        {
            if (stopping.WaitOne(0)) return;
            stopping.Set();
            networkSignal.Set();
            if (watcher != null)
            {
                try { watcher.Enabled = false; watcher.Dispose(); } catch { }
                watcher = null;
            }
            if (tunnelWatcher != null)
            {
                try { tunnelWatcher.Enabled = false; tunnelWatcher.Dispose(); } catch { }
                tunnelWatcher = null;
            }
            if (addressFallback)
            {
                NetworkChange.NetworkAddressChanged -= OnAddressChanged;
            }
            lock (procLock)
            {
                foreach (Process p in running) KillTree(p);
            }
            foreach (Thread t in threads) t.Join(15000);
            Log("Служба остановлена.");
        }

        void StartThread(string name, ThreadStart body)
        {
            Thread t = new Thread(delegate ()
            {
                try { body(); }
                catch (Exception e) { Log("Ошибка в потоке " + name + ": " + e.Message); }
            });
            t.IsBackground = true;
            t.Name = name;
            threads.Add(t);
            t.Start();
        }

        bool Sleep(int seconds)
        {
            // true — служба останавливается
            return stopping.WaitOne(TimeSpan.FromSeconds(seconds));
        }

        // ------------------------------------------------------------------ события сети
        void StartNetworkEvents()
        {
            try
            {
                EventLogQuery q = new EventLogQuery("Microsoft-Windows-NetworkProfile/Operational", PathType.LogName,
                    "*[System[(EventID=10000 or EventID=10001)]]");
                watcher = new EventLogWatcher(q);
                watcher.EventRecordWritten += delegate (object s, EventRecordWrittenEventArgs e)
                {
                    if (e.EventRecord != null) e.EventRecord.Dispose();
                    networkSignal.Set();
                };
                watcher.Enabled = true;
            }
            catch (Exception e)
            {
                // Журнал недоступен — следим за сменой адресов (срабатывает чаще, но тоже годится)
                Log("Не удалось подписаться на журнал NetworkProfile (" + e.Message + ") — слежу за сменой адресов.");
                watcher = null;
                NetworkChange.NetworkAddressChanged += OnAddressChanged;
                addressFallback = true;
            }

            // Запуск и остановка туннеля (кнопки клиента, сторож, Enable): метрика, DNS, WARP
            try
            {
                EventLogQuery q = new EventLogQuery("System", PathType.LogName,
                    "*[System[Provider[@Name='Service Control Manager'] and (EventID=7036)]]");
                tunnelWatcher = new EventLogWatcher(q);
                tunnelWatcher.EventRecordWritten += delegate (object s, EventRecordWrittenEventArgs e)
                {
                    if (e.EventRecord == null) return;
                    bool tunnel = false;
                    try
                    {
                        // param1 — отображаемое имя службы: «WireGuard Tunnel: <имя>»
                        if (e.EventRecord.Properties.Count > 0)
                        {
                            string svc = e.EventRecord.Properties[0].Value as string;
                            tunnel = svc != null && svc.StartsWith("WireGuard Tunnel:", StringComparison.OrdinalIgnoreCase);
                        }
                    }
                    catch { }
                    finally { e.EventRecord.Dispose(); }
                    if (tunnel) networkSignal.Set();
                };
                tunnelWatcher.Enabled = true;
            }
            catch (Exception e)
            {
                Log("Не удалось подписаться на события служб (" + e.Message + ") — запуск и остановку туннеля не отслеживаю.");
                tunnelWatcher = null;
            }
        }

        void OnAddressChanged(object sender, EventArgs e) { networkSignal.Set(); }

        // ------------------------------------------------------------------ три работы
        void WatchdogLoop()
        {
            bool waitingLogged = false;
            while (!stopping.WaitOne(0))
            {
                string args = GetCommand("watchdog");
                if (args == null) { if (Sleep(NoStateCheckSec)) return; continue; }   // туннель не задан
                if (!File.Exists(stateFile))
                {
                    if (!waitingLogged) { Log("Защита выключена — сторож не запускаю, пока её не включат."); waitingLogged = true; }
                    if (Sleep(NoStateCheckSec)) return;
                    continue;
                }
                waitingLogged = false;
                int code = RunScript("сторож", args, 0);
                if (stopping.WaitOne(0)) return;
                Log("Сторож завершился (код " + code + ") — запущу снова через " + WatchdogRestartSec + " с.");
                if (Sleep(WatchdogRestartSec)) return;
            }
        }

        void NetworkLoop()
        {
            if (Sleep(FirstNetworkRunSec)) return;
            networkSignal.Set();
            while (true)
            {
                networkSignal.WaitOne();
                if (stopping.WaitOne(0)) return;
                string args = GetCommand("network");
                if (args == null || !File.Exists(stateFile)) continue;
                // События, пришедшие во время работы скрипта, взведут сигнал ещё раз —
                // следующий проход цикла запустит скрипт повторно (один раз, сколько бы их ни было)
                RunScript("реакция на смену сети", args, NetworkTimeoutSec);
            }
        }

        void EndpointLoop()
        {
            if (Sleep(FirstEndpointRunSec)) return;
            while (!stopping.WaitOne(0))
            {
                string args = GetCommand("endpoint");
                if (args != null && File.Exists(stateFile))
                {
                    RunScript("адреса сервера", args, EndpointTimeoutSec);
                }
                if (Sleep(EndpointEveryMin * 60)) return;
            }
        }

        // ------------------------------------------------------------------ запуск скриптов
        int RunScript(string what, string args, int timeoutSec)
        {
            Process p = new Process();
            p.StartInfo.FileName = powerShell;
            p.StartInfo.Arguments = args;
            p.StartInfo.UseShellExecute = false;
            p.StartInfo.CreateNoWindow = true;
            try { p.Start(); }
            catch (Exception e)
            {
                Log("Не удалось запустить " + what + ": " + e.Message);
                return -1;
            }
            lock (procLock) { running.Add(p); }
            try
            {
                Stopwatch sw = Stopwatch.StartNew();
                while (!p.WaitForExit(1000))
                {
                    if (stopping.WaitOne(0)) { KillTree(p); return -3; }   // служба останавливается
                    if (timeoutSec > 0 && sw.Elapsed.TotalSeconds > timeoutSec)
                    {
                        Log(what + ": скрипт работает дольше " + timeoutSec + " с — останавливаю.");
                        KillTree(p);
                        return -2;
                    }
                }
                p.WaitForExit();   // дождаться закрытия потоков процесса
                return p.ExitCode;
            }
            finally
            {
                lock (procLock) { running.Remove(p); }
                p.Dispose();
            }
        }

        void KillTree(Process p)
        {
            try
            {
                if (p.HasExited) return;
                // taskkill /T — вместе с дочерними процессами (wg.exe, wireguard.exe и т.п.)
                Process k = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "taskkill.exe"),
                    "/T /F /PID " + p.Id) { UseShellExecute = false, CreateNoWindow = true });
                if (k != null) { k.WaitForExit(10000); k.Dispose(); }
                if (!p.HasExited) p.Kill();
            }
            catch { }
        }

        string GetCommand(string key)
        {
            // Файл читается заново при каждом запуске: Enable может поменять его без перезапуска службы
            try
            {
                foreach (string line in File.ReadAllLines(configFile, Encoding.UTF8))
                {
                    int i = line.IndexOf('=');
                    if (i <= 0 || line.TrimStart().StartsWith("#")) continue;
                    if (line.Substring(0, i).Trim() == key)
                    {
                        string v = line.Substring(i + 1).Trim();
                        return v.Length > 0 ? v : null;
                    }
                }
            }
            catch (Exception e)
            {
                Log("Не удалось прочитать " + configFile + ": " + e.Message);
            }
            return null;
        }

        // ------------------------------------------------------------------ журнал
        public void Log(string message)
        {
            string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + message;
            lock (logLock)
            {
                try
                {
                    Directory.CreateDirectory(stateDir);
                    FileInfo fi = new FileInfo(logFile);
                    if (fi.Exists && fi.Length > 1024 * 1024)
                    {
                        string[] all = File.ReadAllLines(logFile, Encoding.UTF8);
                        int keep = Math.Min(all.Length, 2000);
                        string[] tail = new string[keep];
                        Array.Copy(all, all.Length - keep, tail, 0, keep);
                        File.WriteAllLines(logFile, tail, new UTF8Encoding(true));
                    }
                    File.AppendAllText(logFile, line + Environment.NewLine, new UTF8Encoding(true));
                }
                catch { }
                if (Environment.UserInteractive) Console.WriteLine(line);
            }
        }

        // ------------------------------------------------------------------ точка входа
        public static int Main(string[] args)
        {
            string exeDir = Path.GetDirectoryName(System.Reflection.Assembly.GetExecutingAssembly().Location);
            string config = Path.Combine(exeDir, "service.conf");
            string stateDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "WG-LeakGuard");
            bool console = false;
            foreach (string a in args)
            {
                if (a.Equals("/console", StringComparison.OrdinalIgnoreCase)) console = true;
                else if (a.StartsWith("/config:", StringComparison.OrdinalIgnoreCase)) config = a.Substring(8);
                else if (a.StartsWith("/statedir:", StringComparison.OrdinalIgnoreCase)) stateDir = a.Substring(10);
            }
            GuardService svc = new GuardService(config, stateDir);
            if (console)
            {
                svc.StartWork();
                Console.WriteLine("Работаю в консоли. Enter — остановить.");
                Console.ReadLine();
                svc.StopWork();
                return 0;
            }
            ServiceBase.Run(svc);
            return 0;
        }
    }
}
