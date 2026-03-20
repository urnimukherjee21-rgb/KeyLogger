# KeyLogger
As a second-year CSE student stepping into a cybersecurity internship for the first time, I was assigned this minor project to deepen my understanding of OS-level programming and threat detection. The project required me to write tool in C. that could scan a live system and identify keylogger activity through multiple independent detection vectors.
/*
 * keylogger_detector.c
 *
 * Keylogger Detection & Blocking Tool
 * Minor Project - InternVision
 * Urni Mukherjee, BTech CSE, 2nd Year, KIIT University
 *
 * Compile (Linux/macOS):
 *   gcc keylogger_detector.c -o keylogger_detector
 *   sudo ./keylogger_detector
 *
 * Compile (Windows - MinGW):
 *   gcc keylogger_detector.c -o keylogger_detector.exe -lpsapi
 *   Run as Administrator
 *
 * -- honestly took way too long to figure out the /proc parsing part
 *    but it works now so whatever
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <errno.h>

#ifdef _WIN32
    #include <windows.h>
    #include <tlhelp32.h>
    #include <psapi.h>
    #include <winsock2.h>
    #include <iphlpapi.h>
    #pragma comment(lib, "psapi.lib")
    #pragma comment(lib, "iphlpapi.lib")
    #pragma comment(lib, "ws2_32.lib")
    #define PLATFORM "Windows"
    #define PATH_SEP "\\"
#else
    #include <unistd.h>
    #include <dirent.h>
    #include <signal.h>
    #include <sys/types.h>
    #include <sys/stat.h>
    #define PLATFORM "Linux/macOS"
    #define PATH_SEP "/"
#endif
//ANSI color codes - windows terminal supports these now thankfully
#define RED     "\033[91m"
#define GREEN   "\033[92m"
#define YELLOW  "\033[93m"
#define CYAN    "\033[96m"
#define BOLD    "\033[1m"
#define RESET   "\033[0m"

//Config / Constants

#define MAX_THREATS     128
#define MAX_STR         512
#define MAX_NAME        256

//suspicious ports commonly used by keyloggers to send data out
int SUSPICIOUS_PORTS[] = {
    1234, 4444, 5555, 6666, 7777,
    8888, 9999, 31337, 12345, 0  //0 = sentinel
};

//known keylogger process name fragments
const char *SUSPICIOUS_NAMES[] = {
    "keylogger", "kl.exe", "klg", "ratman", "revealer",
    "kidlogger", "ardamax", "spyrix", "refog", "ghostpress",
    "pykeylogger", "logkeys", "blackbox", "spyware",
    "hook32", "winspy", "hookdump", "perfectkl",
    NULL  //sentinel - always keep this last
};

//suspicious strings to look for in startup/config files
const char *STARTUP_KEYWORDS[] = {
    "keylog", "hookkey", "capture", "keystroke",
    "spyware", "remote access", "ratclient",
    NULL
};

//we don't wanna flag legit system stuff
const char *WHITELIST[] = {
    "explorer", "svchost", "system", "dwm",
    "winlogon", "csrss", "lsass", "services",
    "python", "bash", "sh", "cmd", "powershell",
    "code", "gcc", "make", "vim", "nano",
    NULL
};

//Threat record structure                                             
typedef struct {
    char category[64];
    char name[MAX_NAME];
    int  pid;
    char detail[MAX_STR];
    char severity[8];   //"HIGH" or "MED"
    char timestamp[32];
} Threat;

Threat threats[MAX_THREATS];
int threat_count = 0;

//Helper: get current time as string 

void get_time_str(char *buf, int size) {
    time_t t = time(NULL);
    struct tm *tm_info = localtime(&t);
    strftime(buf, size, "%H:%M:%S", tm_info);
}

//Helper: lowercase copy of string
void to_lower(const char *src, char *dst, int size) {
    int i = 0;
    while (src[i] && i < size - 1) {
        dst[i] = (char)tolower((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}
//Helper: check if string contains substring (case insensitive)
int str_contains_icase(const char *haystack, const char *needle) {
    char h[MAX_STR], n[MAX_STR];
    to_lower(haystack, h, sizeof(h));
    to_lower(needle,n, sizeof(n));
    return strstr(h, n) != NULL;
}

//Check if process name is whitelisted
int is_whitelisted(const char *name) {
    for (int i = 0; WHITELIST[i] != NULL; i++) {
        if (str_contains_icase(name, WHITELIST[i]))
            return 1;
    }
    return 0;
}


//Log a threat to our list + print it
void log_threat(const char *category, const char *name, int pid,
                const char *detail, const char *severity) {
    if (threat_count >= MAX_THREATS) {
        printf(YELLOW "[!] Threat list full,too many hits..\n" RESET);
        return;
    }

    Threat *t = &threats[threat_count++];
    strncpy(t->category, category, sizeof(t->category) - 1);
    strncpy(t->name,name,sizeof(t->name)-1);
    t->pid = pid;
    strncpy(t->detail,detail,sizeof(t->detail)- 1);
    strncpy(t->severity,severity, sizeof(t->severity) - 1);
    get_time_str(t->timestamp, sizeof(t->timestamp));

    const char *color = strcmp(severity, "HIGH") == 0 ? RED : YELLOW;
    printf("%s[%s] %s" RESET "->" BOLD "%s" RESET"(PID: %d)\n", color, severity, category, name, pid);
    printf("  -> %s\n", detail);
}

//SCAN 1: Process Names
void scan_process_names(void) {
    printf("\n" CYAN BOLD "[SCAN 1] Checking Running Processes...\n" RESET);
    int found = 0;

#ifdef _WIN32
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        printf("  " YELLOW "[!] Could not take process snapshot.\n" RESET);
        return;
    }

    PROCESSENTRY32 pe;
    pe.dwSize = sizeof(PROCESSENTRY32);

    if (!Process32First(snap, &pe)) {
        CloseHandle(snap);
        return;
    }

    do {
        char *pname = pe.szExeFile;
        int pid = (int)pe.th32ProcessID;

        if (is_whitelisted(pname)) continue;

        for (int i = 0; SUSPICIOUS_NAMES[i] != NULL; i++) {
            if (str_contains_icase(pname, SUSPICIOUS_NAMES[i])) {
                char detail[MAX_STR+MAX_NAME];
                snprintf(detail, sizeof(detail),
                         "Process matches known keylogger pattern: '%s'",
                         SUSPICIOUS_NAMES[i]);
                log_threat("Process Name", pname, pid, detail, "HIGH");
                found++;
                break;
            }
        }
    } while (Process32Next(snap, &pe));

    CloseHandle(snap);

#else
    //Linux: walk /proc/<pid>/comm for process names
    DIR *proc_dir = opendir("/proc");
    if (!proc_dir) {
        printf("  " YELLOW "[!] Can't open /proc, are we on Linux?\n" RESET);
        return;
    }

    struct dirent *entry;
    while ((entry = readdir(proc_dir)) != NULL) {
        //proc entries that are numeric = process directories
        int is_pid_dir = 1;
        for (int i = 0; entry->d_name[i]; i++) {
            if (!isdigit((unsigned char)entry->d_name[i])) {
                is_pid_dir = 0;
                break;
            }
        }
        if (!is_pid_dir) continue;

        int pid = atoi(entry->d_name);

        char comm_path[64];
        snprintf(comm_path, sizeof(comm_path), "/proc/%d/comm", pid);

        FILE *f = fopen(comm_path, "r");
        if (!f) continue;

        char pname[MAX_NAME] = {0};
        if (!fgets(pname, sizeof(pname), f)) {
            fclose(f);
            continue;
        }
        fclose(f);

        //trim trailing newline
        pname[strcspn(pname, "\n")] = '\0';

        if (is_whitelisted(pname)) continue;

        for (int i = 0; SUSPICIOUS_NAMES[i] != NULL; i++) {
            if (str_contains_icase(pname, SUSPICIOUS_NAMES[i])) {
                char detail[MAX_STR+MAX_NAME];
                snprintf(detail, sizeof(detail),
                         "Process name matches keylogger pattern: '%s'",
                         SUSPICIOUS_NAMES[i]);
                log_threat("Process Name", pname, pid, detail, "HIGH");
                found++;
                break;
            }
        }
    }

    closedir(proc_dir);
#endif

    if (found == 0)
        printf("  " GREEN "OK - No suspicious process names found.\n" RESET);
}
//SCAN 2: Open File Descriptors (Linux only via /proc/<pid>/fd)

void scan_open_files(void) {
    printf("\n" CYAN BOLD "[SCAN 2] Scanning Open File Descriptors...\n" RESET);
    int found = 0;

    //suspicious log file fragments
    const char *suspicious_files[] = {
        "keylog", "keystroke", "key_log", "klg_",
        "hook_log", ".kl", "spy_log", "capture_log",
        NULL
    };

#ifdef _WIN32
    printf("  " YELLOW "[!] File descriptor scan not supported on Windows in this version.\n" RESET);
    printf("  " YELLOW " (would need NtQuerySystemInformation – out of scope for this project)\n" RESET);
    return;
#else
    DIR *proc_dir = opendir("/proc");
    if (!proc_dir) {
        printf("  " YELLOW "[!] Cannot open /proc\n" RESET);
        return;
    }

    struct dirent *entry;
    while ((entry = readdir(proc_dir)) != NULL) {
        int is_pid_dir = 1;
        for (int i = 0; entry->d_name[i]; i++) {
            if (!isdigit((unsigned char)entry->d_name[i])) {
                is_pid_dir = 0; break;
            }
        }
        if (!is_pid_dir) continue;

        int pid = atoi(entry->d_name);

        //get process name first
        char comm_path[64];
        snprintf(comm_path, sizeof(comm_path), "/proc/%d/comm", pid);
        FILE *cf = fopen(comm_path, "r");
        if (!cf) continue;
        char pname[MAX_NAME] = {0};
        if (!fgets(pname, sizeof(pname), cf)) { fclose(cf); continue; }
        fclose(cf);
        pname[strcspn(pname, "\n")] = '\0';

        if (is_whitelisted(pname)) continue;

        //now check fd symlinks
        char fd_dir[64];
        snprintf(fd_dir, sizeof(fd_dir), "/proc/%d/fd", pid);

        DIR *fd_dirp = opendir(fd_dir);
        if (!fd_dirp) continue;

        struct dirent *fd_entry;
        while ((fd_entry = readdir(fd_dirp)) != NULL) {
            if (fd_entry->d_name[0] == '.') continue;

            char fd_path[128];
            snprintf(fd_path, sizeof(fd_path), "/proc/%d/fd/%s",
                     pid, fd_entry->d_name);

            char link_target[MAX_STR] = {0};
            ssize_t len = readlink(fd_path, link_target, sizeof(link_target) - 1);
            if (len <= 0) continue;
            link_target[len] = '\0';

            for (int i = 0; suspicious_files[i] != NULL; i++) {
                if (str_contains_icase(link_target, suspicious_files[i])) {
                    char detail[MAX_STR];
                    snprintf(detail, sizeof(detail),
                             "Writing to suspicious file: %s", link_target);
                    log_threat("Suspicious File", pname, pid, detail, "MED");
                    found++;
                    break;
                }
            }
        }
        closedir(fd_dirp);
    }
    closedir(proc_dir);
#endif

    if (found == 0)
        printf("  " GREEN "OK - No suspicious file handles found.\n" RESET);
}
//SCAN 3: Network Connections

void scan_network(void) {
    printf("\n" CYAN BOLD "[SCAN 3] Scanning Network Connections...\n" RESET);
    int found = 0;

#ifdef _WIN32
    //use GetExtendedTcpTable from iphlpapi
    DWORD size = 0;
    GetExtendedTcpTable(NULL, &size, FALSE, AF_INET,TCP_TABLE_OWNER_PID_ALL, 0);
    MIB_EXTCPDPTABLE_OWN_PID *table =
        (MIB_EXTCPDPTABLE_OWN_PID *)malloc(size);
    if (!table) return;

    if (GetExtendedTcpTable(table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
        for (DWORD i = 0; i < table->dwNumEntries; i++) {
            int remote_port = ntohs((u_short)table->table[i].dwRemotePort);
            int pid = (int)table->table[i].dwOwningPid;

            for (int j = 0; SUSPICIOUS_PORTS[j] != 0; j++) {
                if (remote_port == SUSPICIOUS_PORTS[j]) {
                    struct in_addr addr;
                    addr.s_addr = table->table[i].dwRemoteAddr;
                    char ip_str[32];
                    strcpy(ip_str, inet_ntoa(addr));

                    char pname[MAX_NAME] = "Unknown";
                    HANDLE ph = OpenProcess(PROCESS_QUERY_INFORMATION
                                            | PROCESS_VM_READ, FALSE, pid);
                    if (ph) {
                        GetModuleBaseName(ph, NULL, pname, sizeof(pname));
                        CloseHandle(ph);
                    }

                    char detail[MAX_STR + MAX_NAME];
                    snprintf(detail, sizeof(detail),
                             "Outbound to %s:%d (known keylogger port)",
                             ip_str, remote_port);
                    log_threat("Network", pname, pid, detail, "HIGH");
                    found++;
                    break;
                }
            }
        }
    }
    free(table);

#else
    /* Linux: parse /proc/net/tcp */
    FILE *f = fopen("/proc/net/tcp", "r");
    if (!f) {
        printf("  " YELLOW "[!] Cannot open /proc/net/tcp\n" RESET);
        return;
    }

    char line[512];
    fgets(line, sizeof(line), f); /* skip header */

    while (fgets(line, sizeof(line), f)) {
        unsigned int local_addr, rem_addr;
        unsigned int local_port, rem_port;
        int state, uid, inode;

        /* format: sl local_address rem_address st tx:rx tr uid ... */
        int parsed = sscanf(line,
            " %*d: %x:%x %x:%x %x %*x:%*x %*x:%*x %*x %d %*d %d",
            &local_addr, &local_port,
            &rem_addr,   &rem_port,
            &state, &uid, &inode);

        if (parsed < 5) continue;
        if (state != 1) continue; /* 1 = ESTABLISHED */

        int port = (int)rem_port;

        for (int i = 0; SUSPICIOUS_PORTS[i] != 0; i++) {
            if (port == SUSPICIOUS_PORTS[i]) {
                /* convert remote addr to dotted notation */
                unsigned char *b = (unsigned char *)&rem_addr;
                char ip_str[32];
                /* /proc/net/tcp stores in little-endian hex */
                snprintf(ip_str, sizeof(ip_str), "%d.%d.%d.%d",
                         b[0], b[1], b[2], b[3]);

                char detail[MAX_STR+MAX_NAME];
                snprintf(detail, sizeof(detail),
                         "Established connection to %s:%d (known RAT/keylogger port)",
                         ip_str, port);

                /* finding which PID owns this inode is a pain...
                   we'll just flag with inode info for now */
                char inode_str[64];
                snprintf(inode_str, sizeof(inode_str), "inode:%d", inode);
                log_threat("Network", inode_str, -1, detail, "HIGH");
                found++;
                break;
            }
        }
    }
    fclose(f);
#endif

    if (found == 0)
        printf("  " GREEN "OK - No suspicious connections found.\n" RESET);
}

/* ================================================================== */
/*  SCAN 4: Startup Entries                                            */
/* ================================================================== */

/* helper to scan a single text file for suspicious keywords */
static void scan_file_for_keywords(const char *filepath, const char *label) {
    FILE *f = fopen(filepath, "r");
    if (!f) return;

    char line[MAX_STR];
    int lineno = 0;
    while (fgets(line, sizeof(line), f)) {
        lineno++;
        for (int i = 0; STARTUP_KEYWORDS[i] != NULL; i++) {
            if (str_contains_icase(line, STARTUP_KEYWORDS[i])) {
                char detail[MAX_STR*2];
                snprintf(detail, sizeof(detail),
                         "Keyword '%s' on line %d in %s",
                         STARTUP_KEYWORDS[i], lineno, filepath);
                log_threat("Startup Entry", label, -1, detail, "HIGH");
                break; /* one hit per line is enough */
            }
        }
    }
    fclose(f);
}

void scan_startup_entries(void) {
    printf("\n" CYAN BOLD "[SCAN 4] Scanning Startup / Persistence Entries...\n" RESET);
    int before = threat_count;

#ifdef _WIN32
    /* check common autorun registry keys */
    const char *run_keys[] = {
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        NULL
    };
    HKEY roots[] = { HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE };
    const char *root_names[] = { "HKCU", "HKLM" };

    for (int r = 0; r < 2; r++) {
        for (int k = 0; run_keys[k] != NULL; k++) {
            HKEY hkey;
            if (RegOpenKeyEx(roots[r], run_keys[k], 0,
                             KEY_READ, &hkey) != ERROR_SUCCESS)
                continue;

            DWORD idx = 0;
            char val_name[256], val_data[MAX_STR];
            DWORD name_len, data_len, val_type;

            while (1) {
                name_len = sizeof(val_name);
                data_len = sizeof(val_data);
                LONG res = RegEnumValue(hkey, idx++, val_name, &name_len,
                                        NULL, &val_type,
                                        (LPBYTE)val_data, &data_len);
                if (res != ERROR_SUCCESS) break;

                for (int i = 0; STARTUP_KEYWORDS[i] != NULL; i++) {
                    if (str_contains_icase(val_name,  STARTUP_KEYWORDS[i]) ||
                        str_contains_icase(val_data,  STARTUP_KEYWORDS[i])) {
                        char full_key[MAX_STR];
                        snprintf(full_key, sizeof(full_key),
                                 "%s\\%s", root_names[r], run_keys[k]);
                        char detail[MAX_STR*2];
                        snprintf(detail, sizeof(detail),
                                 "Registry: %s -> %s = %s",
                                 full_key, val_name, val_data);
                        log_threat("Startup Entry", val_name, -1, detail, "HIGH");
                        break;
                    }
                }
            }
            RegCloseKey(hkey);
        }
    }

#else
    /* Linux: check common startup locations */
    const char *home = getenv("HOME");
    char path[MAX_STR];

    /* check rc/profile files */
    const char *rc_files[] = {
        "/etc/rc.local",
        "/etc/profile",
        NULL /* home-relative ones added below */
    };

    for (int i = 0; rc_files[i] != NULL; i++)
        scan_file_for_keywords(rc_files[i], rc_files[i]);

    /* home-relative files */
    if (home) {
        const char *home_files[] = {
            "/.bashrc", "/.bash_profile", "/.profile",
            "/.zshrc", "/.zprofile", NULL
        };
        for (int i = 0; home_files[i] != NULL; i++) {
            snprintf(path, sizeof(path), "%s%s", home, home_files[i]);
            scan_file_for_keywords(path, path);
        }

        /* check ~/.config/autostart/ .desktop files */
        snprintf(path, sizeof(path), "%s/.config/autostart", home);
        DIR *d = opendir(path);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (de->d_name[0] == '.') continue;
                char fpath[MAX_STR];
                snprintf(fpath, sizeof(fpath), "%s/%s", path, de->d_name);
                scan_file_for_keywords(fpath, de->d_name);
            }
            closedir(d);
        }
    }

    /* check /etc/init.d/ scripts */
    DIR *initd = opendir("/etc/init.d");
    if (initd) {
        struct dirent *de;
        while ((de = readdir(initd)) != NULL) {
            if (de->d_name[0] == '.') continue;
            snprintf(path, sizeof(path), "/etc/init.d/%s", de->d_name);
            scan_file_for_keywords(path, de->d_name);
        }
        closedir(initd);
    }

    /* also check crontab - keyloggers sometimes use this for persistence */
    /* just try to read /var/spool/cron/crontabs/<user> */
    if (home) {
        const char *user = getenv("USER");
        if (user) {
            snprintf(path, sizeof(path), "/var/spool/cron/crontabs/%s", user);
            scan_file_for_keywords(path, "crontab");
        }
    }
#endif

    if (threat_count == before)
        printf("  " GREEN "OK - No suspicious startup entries found.\n" RESET);
}

/* ================================================================== */
/*  BLOCK: Kill a process                                              */
/* ================================================================== */

int block_process(int pid, const char *name) {
    if (pid <= 0) {
        printf("  " YELLOW "[!] No valid PID for '%s', can't terminate.\n" RESET, name);
        return 0;
    }

#ifdef _WIN32
    HANDLE ph = OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)pid);
    if (!ph) {
        printf("  " RED "[!] Cannot open PID %d (Access Denied? Run as Admin)\n" RESET, pid);
        return 0;
    }
    if (TerminateProcess(ph, 1)) {
        printf("  " GREEN "OK - Terminated '%s' (PID %d)\n" RESET, name, pid);
        CloseHandle(ph);
        return 1;
    } else {
        printf("  " RED "[!] Failed to terminate PID %d\n" RESET, pid);
        CloseHandle(ph);
        return 0;
    }
#else
    if (kill((pid_t)pid, SIGKILL) == 0) {
        printf("  " GREEN "OK - Killed '%s' (PID %d)\n" RESET, name, pid);
        return 1;
    } else {
        printf("  " RED "[!] kill(%d) failed: %s\n" RESET, pid, strerror(errno));
        return 0;
    }
#endif
}

/* ================================================================== */
/*  REPORT                                                             */
/* ================================================================== */

void save_report(void) {
    FILE *f = fopen("scan_report.txt", "w");
    if (!f) {
        printf("  " YELLOW "[!] Could not save report file.\n" RESET);
        return;
    }

    time_t t = time(NULL);
    fprintf(f, "KEYLOGGER DETECTION TOOL - SCAN REPORT\n");
    fprintf(f, "Generated: %s", ctime(&t));
    fprintf(f, "Platform: %s\n", PLATFORM);
    fprintf(f, "==========================================\n\n");

    if (threat_count == 0) {
        fprintf(f, "No threats detected. System appears clean.\n");
    } else {
        fprintf(f, "Total threats found: %d\n\n", threat_count);
        for (int i = 0; i < threat_count; i++) {
            Threat *th = &threats[i];
            fprintf(f, "[%s] %s | Category: %s | Name: %s | PID: %d\n",
                    th->severity, th->timestamp,
                    th->category, th->name, th->pid);
            fprintf(f, "  Detail: %s\n\n", th->detail);
        }
    }

    fclose(f);
    printf("  " GREEN "Report saved to scan_report.txt\n" RESET);
}

void print_report(void) {
    printf("\n" BOLD "=================================================\n");
    printf("           SCAN REPORT - SUMMARY\n");
    printf("=================================================" RESET "\n");

    if (threat_count == 0) {
        printf("\n  " GREEN BOLD "System appears CLEAN. No keyloggers detected.\n" RESET "\n");
        save_report();
        return;
    }

    int high_count = 0, med_count = 0;
    for (int i = 0; i < threat_count; i++) {
        if (strcmp(threats[i].severity, "HIGH") == 0) high_count++;
        else med_count++;
    }

    printf("\n  " RED "Total Threats   : %d\n" RESET, threat_count);
    printf("  " RED "HIGH Severity   : %d\n" RESET, high_count);
    printf("  " YELLOW "MEDIUM Severity : %d\n" RESET, med_count);
    printf("\n");
    printf("  %-8s %-7s %-18s %-25s %s\n",
           "TIME", "SEV", "CATEGORY", "NAME", "PID");
    printf("  %s\n", "------------------------------------------------------"
                     "-----------------------");

    for (int i = 0; i < threat_count; i++) {
        Threat *th = &threats[i];
        const char *color = strcmp(th->severity, "HIGH") == 0 ? RED : YELLOW;
        /* truncate long names for table display */
        char short_name[26] = {0};
        strncpy(short_name, th->name, 24);
        printf("  %s%-8s %-7s %-18s %-25s %d\n" RESET,
               color,
               th->timestamp, th->severity,
               th->category,  short_name, th->pid);
    }

    printf("\n");
    save_report();
}

/* ================================================================== */
/*  BLOCK MENU                                                         */
/* ================================================================== */

void block_menu(void) {
    /* only show processes with a real PID */
    int killable[MAX_THREATS];
    int kcount = 0;
    for (int i = 0; i < threat_count; i++) {
        if (threats[i].pid > 0)
            killable[kcount++] = i;
    }

    if (kcount == 0) {
        printf("\n  " YELLOW "No active processes to terminate.\n" RESET);
        return;
    }

    printf("\n" BOLD RED "Suspicious processes that can be terminated:\n" RESET);
    for (int i = 0; i < kcount; i++) {
        Threat *th = &threats[killable[i]];
        printf("  [%d] PID %-6d  -  %s  (%s)\n",
               i + 1, th->pid, th->name, th->severity);
    }
    printf("  [A] Terminate ALL\n");
    printf("  [S] Skip\n\n");

    printf("  Enter choice: ");
    char input[16];
    if (!fgets(input, sizeof(input), stdin)) return;
    input[strcspn(input, "\n")] = '\0';

    if (input[0] == 'S' || input[0] == 's') {
        printf("  " YELLOW "Skipped.\n" RESET);
        return;
    }

    if (input[0] == 'A' || input[0] == 'a') {
        for (int i = 0; i < kcount; i++) {
            Threat *th = &threats[killable[i]];
            block_process(th->pid, th->name);
        }
        return;
    }

    /* check if numeric */
    int all_digits = 1;
    for (int i = 0; input[i]; i++) {
        if (!isdigit((unsigned char)input[i])) { all_digits = 0; break; }
    }

    if (all_digits) {
        int choice = atoi(input) - 1;
        if (choice >= 0 && choice < kcount) {
            Threat *th = &threats[killable[choice]];
            block_process(th->pid, th->name);
        } else {
            printf("  " RED "Invalid number.\n" RESET);
        }
    } else {
        printf("  " RED "Invalid input. Skipping.\n" RESET);
    }
}

/* ================================================================== */
/*  BANNER                                                             */
/* ================================================================== */

void print_banner(void) {
    printf(CYAN BOLD);
    printf("\n");
    printf(" +---------------------------------------------------------+\n");
    printf(" |   KEYLOGGER DETECTION & BLOCKING TOOL                  |\n");
    printf(" |   Minor Project | InternVision | BTech CSE 2nd Year    |\n");
    printf(" +---------------------------------------------------------+\n");
    printf(RESET);

    time_t t = time(NULL);
    struct tm *tm_info = localtime(&t);
    char timebuf[64];
    strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", tm_info);

    printf(BOLD "  Platform : " RESET "%s\n", PLATFORM);
    printf(BOLD "  Time     : " RESET "%s\n", timebuf);
    printf("\n");
}

/* ================================================================== */
/*  FULL SCAN                                                          */
/* ================================================================== */

void run_full_scan(void) {
    printf(BOLD "\n  Starting full scan...\n" RESET);
    clock_t start = clock();

    scan_process_names();
    scan_open_files();
    scan_network();
    scan_startup_entries();

    double elapsed = (double)(clock() - start) / CLOCKS_PER_SEC;
    printf("\n  " CYAN "Scan completed in %.2f seconds.\n" RESET, elapsed);
}

void run_quick_scan(void) {
    printf(BOLD "\n  Starting quick scan...\n" RESET);
    clock_t start = clock();

    scan_process_names();
    scan_network();

    double elapsed = (double)(clock() - start) / CLOCKS_PER_SEC;
    printf("\n  " CYAN "Quick scan done in %.2f seconds.\n" RESET, elapsed);
}

/* ================================================================== */
/*  MAIN                                                               */
/* ================================================================== */

int main(void) {
    print_banner();

    printf(BOLD "  Select Mode:\n" RESET);
    printf("    [1] Full System Scan  (recommended)\n");
    printf("    [2] Quick Scan        (processes + network)\n");
    printf("    [3] Exit\n\n");
    printf("  Enter choice [1-3]: ");

    char input[8];
    if (!fgets(input, sizeof(input), stdin)) return 0;
    input[strcspn(input, "\n")] = '\0';

    int choice = atoi(input);

    switch (choice) {
        case 1: run_full_scan();  break;
        case 2: run_quick_scan(); break;
        case 3:
            printf("\n  " CYAN "Bye!\n\n" RESET);
            return 0;
        default:
            printf("  " RED "Invalid input. Running full scan.\n" RESET);
            run_full_scan();
            break;
    }

    print_report();

    if (threat_count > 0) {
        printf("\n  " BOLD "Do you want to block detected threats? (y/n): " RESET);
        char ans[4];
        if (fgets(ans, sizeof(ans), stdin)) {
            if (ans[0] == 'y' || ans[0] == 'Y') {
                block_menu();
            }
        }
    }

    printf("\n  " GREEN BOLD "Done. Stay safe!\n\n" RESET);
    return 0;
}
