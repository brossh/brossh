
#include <dlfcn.h>
#include <libsmbclient.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void credentials(const char *server, const char *share, char *workgroup,
                        int workgroup_size, char *username, int username_size,
                        char *password, int password_size) {
    (void)server; (void)share;
    snprintf(workgroup, workgroup_size, "%s", getenv("BROSSH_SMB_PROBE_WORKGROUP") ?: "WORKGROUP");
    snprintf(username, username_size, "%s", getenv("BROSSH_SMB_PROBE_USER") ?: "guest");
    snprintf(password, password_size, "%s", getenv("BROSSH_SMB_PROBE_PASSWORD") ?: "");
}

int main(int argc, char **argv) {
    if (argc != 4) { fprintf(stderr, "usage: %s module-root module-path smb-uri\n", argv[0]); return 2; }
    const char *(*set_modules)(const char *) = dlsym(RTLD_DEFAULT, "set_dyn_MODULESDIR");
    const char *(*get_modules)(void) = dlsym(RTLD_DEFAULT, "get_dyn_MODULESDIR");
    if (!set_modules || !get_modules || !set_modules(argv[1]) || strcmp(get_modules(), argv[1])) {
        fprintf(stderr, "Samba module-directory API unavailable or rejected path\n"); return 1;
    }
    if (smbc_init(credentials, 0) != 0) { perror("smbc_init"); return 1; }
    void *module = dlopen(argv[2], RTLD_NOW);
    if (!module) { fprintf(stderr, "Cannot load module %s: %s\n", argv[2], dlerror()); return 1; }
    int directory = smbc_opendir(argv[3]);
    if (directory < 0) { perror("smbc_opendir"); return 1; }
    if (smbc_closedir(directory) != 0) { perror("smbc_closedir"); return 1; }
    puts("Samba module API, module load and share listing passed");
    return 0;
}
