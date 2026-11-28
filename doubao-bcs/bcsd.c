#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <os/log.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define BCS_VERSION "2.6.5"
#define BCS_MAX_TOOLS 24

extern char **environ;
extern int proc_listallpids(void *buffer, int bufferSize);
extern int proc_pidpath(int pid, void *buffer, uint32_t bufferSize);

#define PROC_PIDPATHINFO_MAXSIZE 4096

static char gDylib[PATH_MAX];
static char gTools[BCS_MAX_TOOLS][PATH_MAX];
static size_t gToolCount;
static pid_t gInjectedPID;
static pid_t gObservedPID;
static unsigned int gAttempts;
static time_t gLastAttempt;
static time_t gLastMissingToolLog;

static void BCSLog(const char *format, ...) {
    char message[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    os_log(OS_LOG_DEFAULT, "BCS %{public}s", message);

    FILE *file = fopen("/var/tmp/bcsd.log", "a");
    if (file) {
        time_t now = time(NULL);
        struct tm local;
        localtime_r(&now, &local);
        char stamp[32];
        strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &local);
        fprintf(file, "%s pid=%d %s\n", stamp, getpid(), message);
        fclose(file);
    }
    file = fopen("/var/mobile/Media/Downloads/BCS/bcsd.log", "a");
    if (file) {
        fprintf(file, "pid=%d %s\n", getpid(), message);
        fclose(file);
    }
}

static int BCSExecutable(const char *path) {
    return path && access(path, X_OK) == 0;
}

static int BCSReadable(const char *path) {
    return path && access(path, R_OK) == 0;
}

static void BCSAddTool(const char *path) {
    if (!BCSExecutable(path) || gToolCount >= BCS_MAX_TOOLS) return;
    for (size_t index = 0; index < gToolCount; index++) {
        if (strcmp(gTools[index], path) == 0) return;
    }
    snprintf(gTools[gToolCount++], PATH_MAX, "%s", path);
}

static void BCSAddToolPattern(const char *pattern) {
    glob_t matches;
    memset(&matches, 0, sizeof(matches));
    if (glob(pattern, 0, NULL, &matches) == 0) {
        for (size_t index = 0; index < matches.gl_pathc; index++) BCSAddTool(matches.gl_pathv[index]);
    }
    globfree(&matches);
}

static void BCSLocateTools(void) {
    gToolCount = 0;
    const char *fixed[] = {
        "/var/jb/basebin/opainject",
        "/var/jb/usr/bin/opainject",
        "/basebin/opainject",
        "/usr/bin/opainject",
        "/usr/libexec/libhooker/libsyringe",
        "/usr/bin/cynject",
        "/usr/bin/cynject.old",
        "/usr/libexec/cynject",
        "/usr/local/bin/cynject",
        "/usr/local/libexec/libhooker/libsyringe",
        "/var/jb/usr/local/bin/cynject",
        "/var/jb/usr/local/libexec/libhooker/libsyringe",
        "/var/jb/usr/libexec/libhooker/libsyringe",
        "/var/jb/usr/bin/cynject",
        "/var/jb/usr/bin/cynject.old",
        "/var/jb/usr/libexec/cynject",
    };
    for (size_t index = 0; index < sizeof(fixed) / sizeof(fixed[0]); index++) BCSAddTool(fixed[index]);
    BCSAddToolPattern("/var/containers/Bundle/Application/.jbroot-*/basebin/opainject");
    BCSAddToolPattern("/var/containers/Bundle/Application/.jbroot-*/usr/bin/opainject");
    BCSAddToolPattern("/var/containers/Bundle/Application/.jbroot-*/usr/libexec/libhooker/libsyringe");
    BCSAddToolPattern("/var/containers/Bundle/Application/.jbroot-*/usr/bin/cynject");
    BCSAddToolPattern("/var/containers/Bundle/Application/.jbroot-*/usr/bin/cynject.old");
    BCSAddToolPattern("/var/containers/Bundle/Application/.jbroot-*/usr/libexec/cynject");
    BCSAddToolPattern("/var/containers/Bundle/Application/.jbroot-*/usr/local/bin/cynject");
    BCSAddToolPattern("/var/containers/Bundle/Application/.jbroot-*/usr/local/libexec/libhooker/libsyringe");
}

static int BCSCopyExisting(char *destination, size_t size, const char *path) {
    if (!BCSReadable(path)) return 0;
    snprintf(destination, size, "%s", path);
    return 1;
}

static void BCSLocateDylib(const char *argv0) {
    gDylib[0] = '\0';
    char executable[PATH_MAX];
    if (realpath(argv0, executable)) {
        char *suffix = strstr(executable, "/usr/libexec/bcsd");
        if (suffix) {
            *suffix = '\0';
            snprintf(gDylib, sizeof(gDylib), "%s/Library/MobileSubstrate/DynamicLibraries/BCSSecurityd.dylib", executable);
            if (!BCSReadable(gDylib)) gDylib[0] = '\0';
        }
    }

    if (!gDylib[0]) {
        BCSCopyExisting(gDylib, sizeof(gDylib), "/var/jb/Library/MobileSubstrate/DynamicLibraries/BCSSecurityd.dylib");
    }
    if (!gDylib[0]) {
        glob_t matches;
        memset(&matches, 0, sizeof(matches));
        const char *pattern = "/var/containers/Bundle/Application/.jbroot-*/Library/MobileSubstrate/DynamicLibraries/BCSSecurityd.dylib";
        if (glob(pattern, 0, NULL, &matches) == 0 && matches.gl_pathc > 0) {
            BCSCopyExisting(gDylib, sizeof(gDylib), matches.gl_pathv[0]);
        }
        globfree(&matches);
    }
}

static void BCSEnsurePublicDir(void) {
    mkdir("/var/mobile/Media/Downloads/BCS", 0755);
    chown("/var/mobile/Media/Downloads/BCS", 501, 501);
    chmod("/var/mobile/Media/Downloads/BCS", 0755);
}

static void BCSProbeCopy(const char *source, const char *name, int index) {
    FILE *input = fopen(source, "rb");
    if (!input) return;
    char destination[PATH_MAX];
    snprintf(destination, sizeof(destination), "/var/mobile/Media/Downloads/BCS/%02d-%s", index, name);
    FILE *output = fopen(destination, "wb");
    if (!output) {
        BCSLog("probe-copy-denied source=%s", source);
        fclose(input);
        return;
    }
    char buffer[16384];
    size_t total = 0;
    for (;;) {
        size_t count = fread(buffer, 1, sizeof(buffer), input);
        if (count) {
            if (fwrite(buffer, 1, count, output) != count) break;
            total += count;
        }
        if (count < sizeof(buffer)) break;
    }
    fclose(input);
    fclose(output);
    chown(destination, 501, 501);
    chmod(destination, 0644);
    BCSLog("probe-copied name=%s bytes=%zu", name, total);
}

static void BCSProbeRoot(const char *root, int index) {
    const char *relative[] = {
        "/basebin/opainject",
        "/usr/bin/opainject",
        "/usr/local/libexec/cranehelperd",
        "/usr/lib/TweakInject/CraneSupport.dylib",
        "/Library/MobileSubstrate/DynamicLibraries/CraneSupport.dylib",
        "/usr/lib/libhooker.dylib",
        "/usr/lib/libsubstrate.dylib",
        "/usr/lib/libellekit.dylib",
        "/Library/Frameworks/ElleKit.framework/ElleKit",
        "/usr/lib/libjailbreakd.dylib",
        "/usr/libexec/jailbreakd",
        "/usr/local/libexec/jailbreakd",
        "/usr/libexec/libhooker/libsyringe",
        "/usr/local/libexec/libhooker/libsyringe",
        "/usr/bin/cynject",
        "/usr/local/bin/cynject",
    };
    for (size_t item = 0; item < sizeof(relative) / sizeof(relative[0]); item++) {
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s%s", root, relative[item]);
        if (access(path, F_OK) != 0) continue;
        const char *name = strrchr(path, '/');
        name = name ? name + 1 : "component";
        BCSLog("probe-found path=%s executable=%d", path, BCSExecutable(path));
        BCSProbeCopy(path, name, index * 100 + (int)item);
    }
}

static void BCSProbe(void) {
    BCSEnsurePublicDir();
    BCSProbeRoot("/var/jb", 0);
    glob_t matches;
    memset(&matches, 0, sizeof(matches));
    if (glob("/var/containers/Bundle/Application/.jbroot-*", 0, NULL, &matches) == 0) {
        for (size_t index = 0; index < matches.gl_pathc; index++) {
            BCSProbeRoot(matches.gl_pathv[index], (int)index + 1);
        }
    }
    globfree(&matches);
    BCSLog("probe-done");
}

static pid_t BCSFindSecurityd(void) {
    int count = proc_listallpids(NULL, 0);
    if (count <= 0) return -1;
    int capacity = count + 64;
    pid_t *pids = calloc((size_t)capacity, sizeof(pid_t));
    if (!pids) return -1;
    count = proc_listallpids(pids, capacity * (int)sizeof(pid_t));
    pid_t result = -1;
    for (int index = 0; index < count; index++) {
        pid_t pid = pids[index];
        if (pid <= 1) continue;
        char path[PROC_PIDPATHINFO_MAXSIZE];
        if (proc_pidpath(pid, path, sizeof(path)) <= 0) continue;
        const char *name = strrchr(path, '/');
        name = name ? name + 1 : path;
        if (strcmp(name, "securityd") == 0) {
            result = pid;
            break;
        }
    }
    free(pids);
    return result;
}

static int BCSInjectedCopyRunning(pid_t pid) {
    FILE *file = fopen("/var/tmp/bcs-securityd.state", "r");
    if (!file) return 0;
    int statePID = -1;
    char version[32] = {0};
    int fields = fscanf(file, "pid=%d version=%31s", &statePID, version);
    fclose(file);
    return fields == 2 && statePID == pid && strcmp(version, BCS_VERSION) == 0;
}

static int BCSRunInjector(const char *tool, pid_t pid) {
    char pidString[32];
    snprintf(pidString, sizeof(pidString), "%d", pid);
    char *arguments[] = {(char *)tool, pidString, gDylib, NULL};
    const char *outputPath = "/var/mobile/Media/Downloads/BCS/injector.log";
    posix_spawn_file_actions_t actions;
    int actionsReady = posix_spawn_file_actions_init(&actions) == 0;
    if (actionsReady && posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, outputPath,
            O_WRONLY | O_CREAT | O_APPEND, 0644) != 0) {
        posix_spawn_file_actions_destroy(&actions);
        actionsReady = 0;
    }
    if (actionsReady) posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO);
    pid_t child = -1;
    int rc = posix_spawn(&child, tool, actionsReady ? &actions : NULL, NULL, arguments, environ);
    if (actionsReady) posix_spawn_file_actions_destroy(&actions);
    chown(outputPath, 501, 501);
    if (rc != 0) {
        BCSLog("inject-spawn-failed tool=%s rc=%d target=%d", tool, rc, pid);
        return rc;
    }
    int status = 0;
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return -1;
}

static void BCSWatch(pid_t securityd) {
    if (securityd <= 1) return;
    if (securityd != gObservedPID) {
        BCSLog("securityd-detected pid=%d previous=%d injected=%d", securityd, gObservedPID, gInjectedPID);
        gObservedPID = securityd;
        gAttempts = 0;
        gLastAttempt = 0;
    }

    time_t now = time(NULL);
    if (securityd == gInjectedPID) return;
    if (gLastAttempt && now - gLastAttempt < (gAttempts < 3 ? 3 : 60)) return;
    if (!gDylib[0]) {
        BCSLocateDylib("/var/jb/usr/libexec/bcsd");
        if (!gDylib[0]) {
            if (now - gLastMissingToolLog > 30) {
                BCSLog("inject-wait=dylib-missing");
                gLastMissingToolLog = now;
            }
            return;
        }
    }

    BCSLocateTools();
    if (!gToolCount) {
        if (now - gLastMissingToolLog > 30) {
            BCSLog("inject-wait=tool-missing");
            gLastMissingToolLog = now;
        }
        gLastAttempt = now;
        return;
    }

    gLastAttempt = now;
    gAttempts++;
    for (size_t index = 0; index < gToolCount; index++) {
        int rc = BCSRunInjector(gTools[index], securityd);
        BCSLog("inject-result target=securityd pid=%d tool=%s rc=%d attempt=%u dylib=%s",
               securityd, gTools[index], rc, gAttempts, gDylib);
        if (rc == 0) {
            usleep(500000);
            BCSLog("inject-verify pid=%d loaded=%d", securityd, BCSInjectedCopyRunning(securityd));
            gInjectedPID = securityd;
            gAttempts = 0;
            gLastAttempt = 0;
            return;
        }
    }
}

int main(int argc, char **argv) {
    BCSEnsurePublicDir();
    BCSLog("start version=%s", BCS_VERSION);
    BCSLocateDylib(argv[0]);
    BCSLocateTools();
    BCSLog("located dylib=%s tools=%zu", gDylib[0] ? gDylib : "missing", gToolCount);

    if (argc > 1 && strcmp(argv[1], "--probe") == 0) {
        BCSProbe();
        return 0;
    }

    if (argc > 1 && strcmp(argv[1], "--once") == 0) {
        pid_t securityd = BCSFindSecurityd();
        if (securityd > 1) BCSWatch(securityd);
        int rc = securityd > 1 && gInjectedPID == securityd ? 0 : 1;
        BCSLog("once-finished rc=%d target=%d", rc, securityd);
        return rc;
    }

    for (;;) {
        pid_t securityd = BCSFindSecurityd();
        if (securityd > 1) {
            BCSWatch(securityd);
        } else if (gInjectedPID > 1) {
            BCSLog("securityd-not-running previous=%d", gInjectedPID);
            gInjectedPID = -1;
            gObservedPID = -1;
            gAttempts = 0;
            gLastAttempt = 0;
        }
        usleep(1000000);
    }
}
