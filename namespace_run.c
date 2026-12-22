/* Private namespace engine. This code runs only in the isolated setup process.
 * Live binds are not snapshots: a changing host tree cannot be proven to keep
 * all path-based denies after setup. Never retry by following a host symlink
 * for a grant, except for the narrow loader forms below. Unknown source links,
 * dangling or protected deny destinations, unavailable kernel operations, and
 * target creation on live binds stop setup. This does not handle hard-link or
 * other independent names for the same host object. */
#define _GNU_SOURCE
#include "namespace_plan.h"
#include <sys/ioctl.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <linux/openat2.h>
#include <linux/securebits.h>
#include <sched.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>
#include "namespace_run.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
/* Use the Linux UAPI alone, including with glibc 2.35. */
#include <linux/mount.h>
#ifndef AT_RECURSIVE
#define AT_RECURSIVE 0x8000
#endif
#define VIS_MNT_DETACH 2
#include <sys/statvfs.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* Private diagnostic: errno is a hint for compound checks. */
static void digits(char *out, unsigned value) {
    for (unsigned i = 10; i; value /= 10)
        out[--i] = (char)('0' + value % 10);
}
static _Noreturn void refused(unsigned stage, unsigned error) {
    char line[] = "stage=0000000000 errno_hint=0000000000\n";
    digits(line + sizeof("stage=") - 1, stage);
    digits(line + sizeof("stage=0000000000 errno_hint=") - 1, error);
    ssize_t sent = write(STDERR_FILENO, line, sizeof line - 1);
    (void)sent;
    _exit(125);
}
#define CHECK(x) \
    do { \
        if (!(x)) \
            refused(__LINE__, (unsigned)errno); \
    } while (0)
static int rooted(int top, const char *path, int links, int flags) {
    struct open_how how = {.flags = O_PATH | O_CLOEXEC | flags,
                           .resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS |
                                      (links ? 0 : RESOLVE_NO_SYMLINKS)};
    return syscall(SYS_openat2, top, path, &how, sizeof how);
}
static unsigned long long mount_id(int fd) {
    struct statx st;
    CHECK(!statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &st) && (st.stx_mask & STATX_MNT_ID));
    return st.stx_mnt_id;
}
struct mask_ref {
    const char *path;
    unsigned long long id;
    int pinned;
};
struct roots {
    int view;
    unsigned long long synthetic;
    int usr;
    struct mask_ref *masks;
    size_t count;
};
static int owned(struct roots *r, int fd) {
    unsigned long long id = mount_id(fd);
    if (id == r->synthetic)
        return 1;
    for (size_t i = 0; i < r->count; i++)
        if (id == r->masks[i].id)
            return 1;
    return 0;
}
static int device_ok(const char *s, dev_t dev) {
    static const struct {
        const char *name;
        unsigned maj, min;
    } table[] = {{"/dev/null", 1, 3},   {"/dev/zero", 1, 5},    {"/dev/full", 1, 7},
                 {"/dev/random", 1, 8}, {"/dev/urandom", 1, 9}, {"/dev/tty", 5, 0}};
    for (size_t i = 0; i < sizeof table / sizeof *table; ++i)
        if (!strcmp(s, table[i].name))
            return major(dev) == table[i].maj && minor(dev) == table[i].min;
    return 0;
}
/* Never create a target on a live bind. An absent parent in such a bind is a refusal. */
static int target(struct roots *r, const char *path, int directory, const char *link) {
    char buf[PATH_MAX];
    size_t len = strlen(path);
    CHECK(len > 1 && len < sizeof buf);
    memcpy(buf, path + 1, len);
    int dir = dup(r->view);
    CHECK(dir >= 0);
    for (char *part = buf;;) {
        char *slash = strchr(part, '/');
        if (slash)
            *slash = 0;
        if (!slash && link) {
            /* A mask can contain more masks, but not links to live data. */
            CHECK(mount_id(dir) == r->synthetic && !symlinkat(link, dir, part));
            close(dir);
            return -1;
        }
        int flags = O_PATH | O_CLOEXEC | O_NOFOLLOW | ((slash || directory) ? O_DIRECTORY : 0);
        int next = openat(dir, part, flags);
        if (next < 0) {
            CHECK(errno == ENOENT && owned(r, dir));
            if (slash || directory)
                CHECK(!mkdirat(dir, part, 0755));
            else {
                int tmp =
                    openat(dir, part, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY | O_CLOEXEC, 0600);
                CHECK(tmp >= 0 && !close(tmp));
            }
            next = openat(dir, part, flags);
        }
        struct stat st;
        CHECK(next >= 0 && !fstat(next, &st) && !S_ISLNK(st.st_mode));
        close(dir);
        dir = next;
        if (!slash)
            return dir;
        part = slash + 1;
    }
}
static void protect(int fd, unsigned long long set, int recursive) {
    struct mount_attr a = {.attr_set = set};
    CHECK(!syscall(SYS_mount_setattr, fd, "", AT_EMPTY_PATH | (recursive ? AT_RECURSIVE : 0), &a,
                   sizeof a));
}
static void attach(int from, int to) {
    CHECK(!syscall(SYS_move_mount, from, "", to, "",
                   MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH));
    close(from);
    close(to);
}
#define synthetic_fs(type, mode) detached_fs(type, mode, __LINE__)
static int detached_fs(const char *type, const char *mode, unsigned stage) {
    int ctx = syscall(SYS_fsopen, type, FSOPEN_CLOEXEC);
    CHECK(ctx >= 0);
    if (mode)
        CHECK(!syscall(SYS_fsconfig, ctx, FSCONFIG_SET_STRING, "mode", mode, 0));
    CHECK(!syscall(SYS_fsconfig, ctx, FSCONFIG_CMD_CREATE, NULL, NULL, 0));
    int fs = syscall(SYS_fsmount, ctx, FSMOUNT_CLOEXEC,
                     MOUNT_ATTR_NODEV | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NOEXEC);
    if (fs < 0)
        refused(stage, (unsigned)errno);
    close(ctx);
    return fs;
}
enum verify_kind { VERIFY_NONE, VERIFY_FILE_MASK, VERIFY_DIR_MASK, VERIFY_DENY };
struct prepared {
    struct mount_step step;
    int tree, directory, pinned, rank;
    enum verify_kind verify;
    int source_link;
    const char *alias;
};
/* Unrestricted Vis lists these aliases as same-name binds; keep a single
   guest path to the projected system tree, not two independent mounts. */
static const char *system_alias(const char *path) {
    static const char *const paths[] = {"/bin", "/sbin", "/lib", "/lib32", "/lib64"};
    static const char *const dests[] = {
        "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib32", "/usr/lib64"};
    for (size_t i = 0; i < sizeof paths / sizeof *paths; ++i)
        if (!strcmp(path, paths[i]))
            return dests[i];
    return NULL;
}
static int clone_tree(int src, int dir, unsigned long long attrs) {
    int flags = OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_EMPTY_PATH | (dir ? AT_RECURSIVE : 0);
    int tree = syscall(SYS_open_tree, src, "", flags);
    CHECK(tree >= 0);
    protect(tree, attrs, dir);
    return tree;
}
/* UID 0 is meaningful only in the launcher's original user namespace.
   Hold the inode until the private mount namespace has its own handle. */
struct evidence {
    int held;
    struct stat identity;
};
struct vis_proof {
    struct evidence link, file;
    int source_link;
};
static void prove(struct evidence *e, int fd, const struct stat *st, int capture) {
    if (capture) {
        CHECK(st->st_uid == 0 && !e->held);
        int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
        CHECK(copy >= 3);
        e->held = copy;
        e->identity = *st;
        return;
    }
    const struct stat *saved = &e->identity;
    CHECK(e->held >= 3 && saved->st_dev == st->st_dev && saved->st_ino == st->st_ino &&
          saved->st_mode == st->st_mode && saved->st_ctim.tv_sec == st->st_ctim.tv_sec &&
          saved->st_ctim.tv_nsec == st->st_ctim.tv_nsec);
    CHECK(!close(e->held));
    e->held = 0;
}
static int narrow_file_link(int host, const char *path, struct vis_proof *pin, int capture) {
    int fd = -1;
    if (!strcmp(path, "/etc/localtime")) {
        int link = rooted(host, path, 0, O_NOFOLLOW);
        char text[PATH_MAX];
        struct stat st;
        CHECK(link >= 0 && !fstat(link, &st) && S_ISLNK(st.st_mode));
        prove(&pin->link, link, &st, capture);
        ssize_t n = readlinkat(link, "", text, sizeof text - 1);
        CHECK(!close(link) && n > 0 && (size_t)n < sizeof text - 1);
        text[n] = 0;
        const char *zone = !strncmp(text, "../", 3) ? text + 2 : text;
        CHECK(clean_path(zone) && beneath(zone, "/usr/share/zoneinfo"));
        fd = rooted(host, zone, 0, 0);
    } else {
        static const char *const roots[] = {
            "/usr/lib", "/usr/lib64", "/usr/lib32", "/lib", "/lib64", "/lib32"};
        for (size_t i = 0; i < sizeof roots / sizeof *roots; ++i) {
            size_t n = strlen(roots[i]);
            if (!beneath(path, roots[i]) || path[n] != '/')
                continue;
            const char *name = strrchr(path, '/') + 1;
            if ((strncmp(name, "lib", 3) && strncmp(name, "ld", 2)) || !strstr(name, ".so"))
                break;
            int root = rooted(host, roots[i], 0, O_DIRECTORY);
            CHECK(root >= 0);
            struct open_how how = {.flags = O_PATH | O_CLOEXEC,
                                   .resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS};
            fd = syscall(SYS_openat2, root, path + n + 1, &how, sizeof how);
            CHECK(!close(root));
            break;
        }
    }
    if (fd >= 0) {
        struct stat st;
        CHECK(!fstat(fd, &st) && S_ISREG(st.st_mode) && !(st.st_mode & 0022));
        prove(&pin->file, fd, &st, capture);
    }
    return fd;
}
static struct prepared prepare(int host, struct mount_step m, int device, int system,
                               struct vis_proof *pin, int capture) {
    struct prepared item = {.step = m, .tree = -1, .pinned = -1};
    if (m.action == NS_LINK || m.action == NS_HIDE || m.action == NS_DENY)
        return item;
    CHECK(m.action == NS_READ || m.action == NS_REQUIRE_READ || m.action == NS_WRITE);
    int src = rooted(host, m.source, 0, 0);
    if (src < 0 && errno == ELOOP && m.action == NS_READ && !device) {
        CHECK(pin);
        if (capture) pin->source_link = 1;
        else CHECK(pin->source_link);
        const char *alias = system ? system_alias(m.source) : NULL;
        if (alias) {
            int link = rooted(host, m.source, 0, O_NOFOLLOW);
            char text[PATH_MAX];
            struct stat st;
            CHECK(link >= 0 && !fstat(link, &st) && S_ISLNK(st.st_mode));
            prove(&pin->link, link, &st, capture);
            ssize_t n = readlinkat(link, "", text, sizeof text - 1);
            CHECK(!close(link) && n > 0 && (size_t)n < sizeof text - 1);
            text[n] = 0;
            CHECK(!strcmp(text, alias) || !strcmp(text, alias + 1));
            item.alias = alias;
            return item;
        }
        /* Only known loader
           forms may import a symlink referent from the host. A visible guest
           symlink always takes the restriction path in project(). */
        item.source_link = 1;
        src = narrow_file_link(host, m.source, pin, capture);
        if (src < 0)
            return item;
    }
    else if (pin) CHECK(!pin->source_link);
    if (capture) {
        if (src >= 0) CHECK(!close(src));
        else CHECK(errno == ENOENT);
        return item;
    }
    if (src < 0 && errno == ENOENT && !device && (m.action == NS_READ || m.action == NS_WRITE))
        return item;
    struct stat st;
    CHECK(src >= 0 && !fstat(src, &st));
    if (device)
        CHECK(S_ISCHR(st.st_mode) && device_ok(m.source, st.st_rdev));
    item.directory = S_ISDIR(st.st_mode);
    item.tree = clone_tree(src, item.directory,
                      MOUNT_ATTR_NOSUID | (device ? 0 : MOUNT_ATTR_NODEV) |
                          (m.action == NS_WRITE ? 0 : MOUNT_ATTR_RDONLY) |
                          (null_mask(m) ? MOUNT_ATTR_NOEXEC : 0));
    CHECK(!close(src));
    return item;
}
/* Use the proc name only to reject protected destinations and verify the
   identity. It never authorizes or replaces the pinned destination fd. */
static int restriction_target(struct roots *r, const char *path) {
    int fd = rooted(r->view, path, 1, 0);
    CHECK(fd >= 0);
    char name[64], real[PATH_MAX];
    int n = snprintf(name, sizeof name, "/proc/self/fd/%d", fd);
    CHECK(n > 0 && (size_t)n < sizeof name);
    ssize_t len = readlink(name, real, sizeof real - 1);
    CHECK(len > 0 && (size_t)len < sizeof real - 1);
    real[len] = 0;
    if (!clean_path(real) || engine_path(real)) refused(10002, EPERM);
    int verify = rooted(r->view, real, 0, 0);
    struct stat a, b;
    CHECK(verify >= 0 && !fstat(fd, &a) && !fstat(verify, &b) &&
          a.st_dev == b.st_dev && a.st_ino == b.st_ino && mount_id(fd) == mount_id(verify));
    CHECK(!close(verify));
    return fd;
}
static int same_object(int a, int b) {
    struct stat x, y;
    CHECK(a >= 0 && b >= 0 && !fstat(a, &x) && !fstat(b, &y));
    return x.st_dev == y.st_dev && x.st_ino == y.st_ino && mount_id(a) == mount_id(b);
}
static unsigned long fs_flags(int fd) {
    struct statvfs st;
    CHECK(fd >= 0 && !fstatvfs(fd, &st));
    return st.f_flag;
}
static const unsigned long read_flags = ST_RDONLY | ST_NODEV | ST_NOSUID;

static int alias_referent(struct roots *r, const char *path) {
    int usr = rooted(r->view, "/usr", 0, O_DIRECTORY);
    CHECK(same_object(usr, r->usr) && (fs_flags(usr) & read_flags) == read_flags);
    int fd = rooted(usr, path + sizeof("/usr") - 1, 0, O_DIRECTORY);
    int missing = fd < 0 && errno == ENOENT;
    CHECK((fd >= 0 || missing) && !close(usr));
    return fd;
}
static void verify_alias(struct roots *r, const struct prepared *item, int referent) {
    int link = rooted(r->view, item->step.target, 0, O_NOFOLLOW);
    struct stat st;
    char text[PATH_MAX];
    CHECK(link >= 0 && !fstat(link, &st) && S_ISLNK(st.st_mode));
    ssize_t n = readlinkat(link, "", text, sizeof text);
    CHECK(n >= 0 && (size_t)n == strlen(item->alias) && !memcmp(text, item->alias, (size_t)n) &&
          !close(link));
    int fd = rooted(r->view, item->step.target, 1, O_DIRECTORY);
    if (referent < 0) CHECK(fd < 0 && errno == ENOENT);
    else CHECK(same_object(fd, referent) && !close(fd));
}
/* A missing deny target must stay absent under a read-only guest parent.
   Never consult the host, even for an optional or missing grant. */
static unsigned long long verify_absence(struct roots *r, const char *path,
                                         const struct prepared *items, size_t count) {
    char name[PATH_MAX];
    CHECK(!engine_path(path) && strlen(path) < sizeof name);
    strcpy(name, path);
    /* A later mask may hide the link itself. In that case the guest
       spelling has no symlink and its own nearest parent must be read-only. */
    CHECK(rooted(r->view, path, 0, 0) < 0);
    int translate = errno == ELOOP;
    CHECK(translate || errno == ENOENT);
    /* Only translate a guest directory installed and verified by setup.
       Recheck the requested spelling too. No further links are allowed. */
    for (size_t i = 0; translate && i < count; ++i) {
        const struct prepared *a = &items[i];
        if (!beneath(path, a->step.target)) continue;
        const char *alias = a->alias;
        if (!alias && a->step.action == NS_LINK) {
            /* Only the exact compiler-created link to a guest directory.
               Neither the link parent nor the referent may traverse links. */
            alias = a->step.source;
            CHECK(!engine_path(alias));
            struct prepared link = *a;
            link.alias = alias;
            int dir = rooted(r->view, alias, 0, O_DIRECTORY);
            CHECK(dir >= 0 || errno == ENOENT);
            verify_alias(r, &link, dir);
            if (dir >= 0) CHECK(!close(dir));
        }
        if (!alias) continue;
        CHECK(rooted(r->view, path, 1, 0) < 0 && errno == ENOENT);
        int n = snprintf(name, sizeof name, "%s%s", alias, path + strlen(a->step.target));
        CHECK(n > 0 && (size_t)n < sizeof name && clean_path(name) && !engine_path(name));
        break;
    }
    CHECK(rooted(r->view, name, 0, 0) < 0 && errno == ENOENT);
    for (;;) {
        char *slash = strrchr(name, '/');
        CHECK(slash);
        if (slash == name) {
            CHECK(fs_flags(r->view) & ST_RDONLY);
            return mount_id(r->view);
        }
        *slash = 0;
        int dir = rooted(r->view, name, 0, O_DIRECTORY);
        if (dir >= 0) {
            if (!(fs_flags(dir) & ST_RDONLY)) refused(10004, EACCES);
            unsigned long long id = mount_id(dir);
            CHECK(!close(dir));
            return id;
        }
        CHECK(errno == ENOENT);
    }
}
static void pin_attached(struct roots *r, struct prepared *item, unsigned long long id) {
    int fd = restriction_target(r, item->step.target);
    CHECK(mount_id(fd) == id && item->pinned < 0);
    item->pinned = fd;
}
static void project(struct roots *r, struct prepared *item, const struct prepared *prior,
                    size_t count) {
    struct mount_step m = item->step;
    if (m.action == NS_LINK) {
        target(r, m.target, 0, m.source);
        return;
    }
    /* Never graft a grant through a guest symlink. Restrictive operations
       resolve in the current guest tree without following proc magic links. */
    int to = rooted(r->view, m.target, 0, 0);
    int linked = to < 0 && errno == ELOOP;
    if (linked) {
        CHECK(m.action == NS_READ || m.action == NS_HIDE || m.action == NS_DENY);
        if (m.action == NS_DENY) {
            int visible = rooted(r->view, m.target, 1, 0);
            if (visible < 0 && errno == ENOENT) return; /* Verify after locking. */
            CHECK(visible >= 0 && !close(visible));
        }
        to = restriction_target(r, m.target);
    } else if (to < 0) {
        CHECK(errno == ENOENT);
    }
    if (item->alias) {
        CHECK(!linked && to < 0);
        int referent = alias_referent(r, item->alias);
        CHECK((fs_flags(referent) & read_flags) == read_flags);
        target(r, m.target, 0, item->alias);
        verify_alias(r, item, referent);
        CHECK(!close(referent));
        return;
    }
    if (m.action == NS_DENY && to < 0)
        return; /* Recheck absence after all projections and locks. */
    enum verify_kind mask = m.action == NS_HIDE ? VERIFY_DIR_MASK :
                            null_mask(m) ? VERIFY_FILE_MASK : VERIFY_NONE;
    if (to >= 0 && mask) {
        for (size_t i = 0; i < count; ++i) {
            if (prior[i].verify != mask || !same_object(to, prior[i].pinned)) continue;
            if (item->tree >= 0) CHECK(!close(item->tree));
            item->verify = mask;
            item->pinned = to;
            return;
        }
    }
    int replaces_usr = r->usr >= 0 && to >= 0 && same_object(r->usr, to);
    if (m.action == NS_HIDE) {
        if (to < 0)
            to = target(r, m.target, 1, NULL);
        struct stat st;
        CHECK(!fstat(to, &st) && S_ISDIR(st.st_mode));
        int fs = synthetic_fs("tmpfs", "0755");
        unsigned long long id = mount_id(fs);
        attach(fs, to);
        item->verify = VERIFY_DIR_MASK;
        pin_attached(r, item, id);
        if (replaces_usr) {
            CHECK(!close(r->usr));
            r->usr = fcntl(item->pinned, F_DUPFD_CLOEXEC, 4);
            CHECK(r->usr >= 0);
        }
        r->masks[r->count++] = (struct mask_ref){m.target, id, item->pinned};
        return;
    }
    int masking = null_mask(m);
    int restricting = (linked || (item->source_link && to >= 0)) && !masking;
    int deny = m.action == NS_DENY || restricting;
    if (deny) {
        /* Deny-write must not graft host data or regain writable submounts.
           Clone ONLY the currently visible guest referent. */
        struct stat st;
        CHECK(!fstat(to, &st));
        if (item->tree >= 0)
            CHECK(!close(item->tree));
        for (size_t i = 0; i < count; ++i) {
            if (prior[i].verify == VERIFY_DENY && same_object(to, prior[i].pinned)) {
                item->verify = VERIFY_DENY;
                item->pinned = to;
                return;
            }
        }
        item->tree = clone_tree(to, S_ISDIR(st.st_mode),
                               MOUNT_ATTR_RDONLY | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOSUID);
    }
    if (item->tree < 0) {
        CHECK(!item->source_link && to < 0);
        return;
    }
    if (to < 0) {
        for (size_t i = 0; i < r->count; ++i)
            CHECK(masking || !beneath(m.target, r->masks[i].path));
        to = target(r, m.target, item->directory, NULL);
    }
    if (!restricting && !masking) {
        unsigned long long id = mount_id(to);
        for (size_t i = 0; i < r->count; ++i)
            CHECK(id != r->masks[i].id);
    }
    unsigned long long id = mount_id(item->tree);
    attach(item->tree, to);
    item->verify = masking ? VERIFY_FILE_MASK : deny ? VERIFY_DENY : VERIFY_NONE;
    if (item->verify) {
        pin_attached(r, item, id);
        if (replaces_usr && deny) {
            CHECK(!close(r->usr));
            r->usr = fcntl(item->pinned, F_DUPFD_CLOEXEC, 4);
            CHECK(r->usr >= 0);
        }
    } else if (m.action == NS_WRITE && !engine_path(m.target)) {
        item->pinned = rooted(r->view, m.target, 0, 0);
        CHECK(item->pinned >= 0 && mount_id(item->pinned) == id);
    }
    if (count == 0 && !strcmp(m.target, "/usr") &&
        (m.action == NS_READ || m.action == NS_REQUIRE_READ)) {
        r->usr = rooted(r->view, "/usr", 0, O_DIRECTORY);
        CHECK(r->usr >= 0 && mount_id(r->usr) == id);
    }
}
/* mountinfo supplies mount-parent IDs and per-mount VFS options, not paths
   to reopen. The setup process owns this private tree and has not run guests. */
struct mount_entry {
    unsigned long long id, parent;
    unsigned long flags;
    enum verify_kind verify;
};
static int compare_mounts(const void *a, const void *b) {
    unsigned long long x = ((const struct mount_entry *)a)->id;
    unsigned long long y = ((const struct mount_entry *)b)->id;
    return (x > y) - (x < y);
}
static struct mount_entry *find_mount(struct mount_entry *list, size_t count,
                                      unsigned long long id) {
    struct mount_entry key = {.id = id};
    return bsearch(&key, list, count, sizeof *list, compare_mounts);
}
static unsigned long mount_flags(const char *options) {
    unsigned long flags = 0;
    for (;;) {
        size_t n = strcspn(options, ", \n");
        if (n == 2 && !memcmp(options, "ro", n))
            flags |= ST_RDONLY;
        if (n == 5 && !memcmp(options, "nodev", n))
            flags |= ST_NODEV;
        if (n == 6 && !memcmp(options, "nosuid", n))
            flags |= ST_NOSUID;
        if (n == 6 && !memcmp(options, "noexec", n))
            flags |= ST_NOEXEC;
        options += n;
        if (*options != ',')
            return flags;
        ++options;
    }
}
static struct mount_entry *mount_table(size_t *count) {
    FILE *f = fopen("/proc/self/mountinfo", "re");
    CHECK(f);
    struct mount_entry *list = NULL;
    char *line = NULL;
    size_t size = 0, capacity = 0;
    *count = 0;
    while (getline(&line, &size, f) >= 0) {
        struct mount_entry entry = {0};
        int offset = 0;
        CHECK(sscanf(line, "%llu %llu %*s %*s %*s %n", &entry.id, &entry.parent, &offset) == 2 &&
              offset > 0 && line[offset] && entry.id && entry.parent);
        entry.flags = mount_flags(line + offset);
        if (*count == capacity) {
            CHECK(capacity <= (size_t)-1 / sizeof *list / 2);
            capacity = capacity ? 2 * capacity : 32;
            struct mount_entry *next = realloc(list, capacity * sizeof *list);
            CHECK(next);
            list = next;
        }
        list[(*count)++] = entry;
    }
    CHECK(!ferror(f) && feof(f) && !fclose(f) && *count);
    free(line);
    qsort(list, *count, sizeof *list, compare_mounts);
    for (size_t i = 1; i < *count; ++i)
        CHECK(list[i - 1].id < list[i].id);
    return list;
}
/* Keep grants in plan order. Apply the final deny block to the guest view
   before masks, parents first: a recursive clone changes child mount IDs.
   Use guest names from pinned descriptors, not host paths or alias spelling. */
static void project_plan(struct roots *r, struct prepared *items, size_t count) {
    size_t start = count;
    while (start) {
        struct mount_step m = items[start - 1].step;
        if (m.action != NS_DENY && m.action != NS_HIDE && !null_mask(m)) break;
        --start;
    }
    for (size_t i = 0; i < start; ++i)
        project(r, &items[i], items, i);
    for (size_t i = start; i < count; ++i) {
        struct prepared current = items[i];
        current.rank = PATH_MAX + 1;
        if (current.step.action == NS_DENY) {
            current.rank = PATH_MAX;
            int fd = rooted(r->view, current.step.target, 1, 0);
            if (fd < 0) CHECK(errno == ENOENT);
            else {
                char link[64], path[PATH_MAX];
                int n = snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
                CHECK(n > 0 && (size_t)n < sizeof link);
                ssize_t size = readlink(link, path, sizeof path);
                CHECK(size > 0 && (size_t)size < sizeof path && !close(fd));
                current.rank = (int)size;
            }
        }
        size_t j = i;
        while (j > start && items[j - 1].rank > current.rank) {
            items[j] = items[j - 1];
            --j;
        }
        items[j] = current;
    }
    for (size_t i = start; i < count; ++i)
        project(r, &items[i], items, i);
}
/* A nested mask may materialize an intermediate directory after a deny.
   Accept only a directory on the same pinned read-only mask mount. Each
   mask still needs its own visibility, mount ancestry and flags checks. */
static int covered_by_mask(int fd, const struct prepared *items, size_t count) {
    for (size_t j = 0; j < count; ++j) {
        if (items[j].verify == VERIFY_FILE_MASK && same_object(fd, items[j].pinned)) return 1;
        if (items[j].verify != VERIFY_DIR_MASK || mount_id(fd) != mount_id(items[j].pinned)) continue;
        struct stat st;
        unsigned long required = read_flags | ST_NOEXEC;
        CHECK(!fstat(fd, &st) && S_ISDIR(st.st_mode) && (fs_flags(fd) & required) == required);
        return 1;
    }
    return 0;
}
/* Check the retained mount even when a later mask hides its path. */
static void verify_pin(struct mount_entry *list, size_t mounts, const struct prepared *item) {
    int fd = item->pinned;
    struct mount_entry *entry = find_mount(list, mounts, mount_id(fd));
    CHECK(entry && (!entry->verify || entry->verify == item->verify));
    entry->verify = item->verify;
    unsigned long required = read_flags;
    unsigned long actual = fs_flags(fd);
    if (item->verify == VERIFY_FILE_MASK) {
        struct stat st;
        CHECK(!fstat(fd, &st) && S_ISCHR(st.st_mode) && device_ok("/dev/null", st.st_rdev));
        required = ST_RDONLY | ST_NOSUID | ST_NOEXEC;
        CHECK(!((actual | entry->flags) & ST_NODEV));
    } else if (item->verify == VERIFY_DIR_MASK) {
        struct stat st;
        CHECK(!fstat(fd, &st) && S_ISDIR(st.st_mode));
        required |= ST_NOEXEC;
    }
    CHECK((actual & required) == required && (entry->flags & required) == required);
}
static void verify_filesystem(struct roots *r, const struct prepared *items, size_t count) {
    size_t mounts = 0;
    struct mount_entry *list = NULL;
    CHECK(fs_flags(r->view) & ST_RDONLY);
    /* Restricted plans may synthesize /usr or mount it after other paths. */
    int usr = rooted(r->view, "/usr", 0, O_DIRECTORY);
    if (usr < 0) {
        CHECK(errno == ENOENT && r->usr < 0);
    } else {
        CHECK(fs_flags(usr) & ST_RDONLY);
        if (r->usr >= 0)
            CHECK(same_object(usr, r->usr) && vis_alias_flags(fs_flags(usr), 0));
        CHECK(!close(usr));
    }
    for (size_t i = 0; i < count; ++i) {
        const struct prepared *item = &items[i];
        if (item->alias) {
            /* Resolve the exact /usr child again. Ordered explicit mounts on
               that child may now be visible by both of its names. */
            int referent = alias_referent(r, item->alias);
            verify_alias(r, item, referent);
            if (referent < 0) {
                /* A verified empty /usr mask may hide its merged children. */
                size_t j = i + 1;
                for (; j < count; ++j)
                    if (items[j].verify == VERIFY_DIR_MASK && same_object(r->usr, items[j].pinned)) break;
                CHECK(j < count);
                continue;
            }
            int writable = 0;
            /* An explicit, still-visible writable projection can replace only
               its own exact alias target; never infer a grant from its flags. */
            for (size_t j = i + 1; j < count; ++j)
                if (items[j].step.action == NS_WRITE && items[j].pinned >= 0 &&
                    !strcmp(items[j].step.target, item->alias) &&
                    same_object(items[j].pinned, referent))
                    writable = 1;
            CHECK(vis_alias_flags(fs_flags(referent), writable));
            CHECK(!close(referent));
        }
        if (!item->verify) {
            if (item->step.action == NS_DENY) {
                int fd = rooted(r->view, item->step.target, 1, 0);
                if (fd < 0) {
                    CHECK(errno == ENOENT);
                    verify_absence(r, item->step.target, items, count);
                } else {
                    CHECK(covered_by_mask(fd, items, count) && !close(fd));
                }
            }
            continue;
        }
        if (!list) list = mount_table(&mounts);
        verify_pin(list, mounts, item);
        {
            int visible = rooted(r->view, item->step.target, 1, 0);
            if (visible < 0) {
                CHECK(errno == ENOENT);
                unsigned long long covering = verify_absence(r, item->step.target, items, count);
                size_t j = i + 1;
                for (; j < count; ++j)
                    if (items[j].verify == VERIFY_DIR_MASK &&
                        mount_id(items[j].pinned) == covering) break;
                CHECK(j < count);
                continue;
            }
            CHECK(!close(visible));
        }
        int fd = restriction_target(r, item->step.target);
        if (!same_object(fd, item->pinned)) {
            if (item->verify == VERIFY_DENY) {
                CHECK(covered_by_mask(fd, items, count));
            } else if (item->verify == VERIFY_FILE_MASK) {
                /* A new mask after a directory replacement must itself be
                   the exact later file pin, not just another null device. */
                size_t j = i + 1;
                for (; j < count; ++j)
                    if (items[j].verify == VERIFY_FILE_MASK && same_object(fd, items[j].pinned)) break;
                CHECK(j < count);
            } else {
                /* A later parent mask hid this directory. A deeper mount
                   recreated the path, not the original subtree. */
                struct stat st;
                CHECK(item->verify == VERIFY_DIR_MASK && !fstat(fd, &st) && S_ISDIR(st.st_mode) &&
                      covered_by_mask(fd, items + i + 1, count - i - 1));
            }
            CHECK(!close(fd));
            continue;
        }
        CHECK(!close(fd));
    }
    for (size_t i = 0; i < mounts; ++i) {
        struct mount_entry *entry = &list[i];
        struct mount_entry *ancestor = entry;
        size_t depth = 0;
        while (ancestor->id != r->synthetic) {
            CHECK(++depth <= mounts);
            if (ancestor->verify == VERIFY_DENY && entry->verify != VERIFY_FILE_MASK)
                CHECK((entry->flags & read_flags) == read_flags);
            if (ancestor->verify == VERIFY_DIR_MASK)
                CHECK(entry->verify == VERIFY_DIR_MASK || entry->verify == VERIFY_FILE_MASK);
            ancestor = find_mount(list, mounts, ancestor->parent);
            CHECK(ancestor);
        }
    }
    free(list);
}
static int system_step(int system, int first, struct mount_step m) {
    if (first)
        return (m.action == NS_READ || m.action == NS_REQUIRE_READ) && !strcmp(m.target, "/usr");
    return system && m.action == NS_READ && system_alias(m.target) && !null_mask(m);
}
struct vis_proof *vis_capture(int n, char **v, int bridge) {
    struct ns_plan p;
    CHECK(parse_plan(v, n, bridge, &p));
    struct vis_proof *pins = mmap(NULL, (size_t)p.end * sizeof *pins, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(pins != MAP_FAILED);
    int host = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    CHECK(host >= 0);
    int system = 0;
    for (int i = p.start; i < p.end;) {
        int slot = i;
        struct mount_step m;
        CHECK(next_mount(v, p.end, &i, &m));
        system = system_step(system, slot == p.start, m);
        if (m.action == NS_READ && !null_mask(m))
            prepare(host, m, 0, system, &pins[slot], 1);
    }
    CHECK(!close(host));
    return pins;
}
static void filesystem(char **v, struct ns_plan *p, struct vis_proof *pins) {
    CHECK(!syscall(SYS_mount, NULL, "/", NULL, (unsigned long)(MS_REC | MS_PRIVATE), NULL));
    int host = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    CHECK(host >= 0);
    /* Clone while sources still belong to this mount namespace and /tmp is visible. */
    const char *dev[] = {"/dev/null",   "/dev/zero",    "/dev/full",
                         "/dev/random", "/dev/urandom", "/dev/tty"};
    const size_t devices = sizeof dev / sizeof *dev;
    const size_t capacity = devices + (size_t)(p->end - p->start);
    size_t length = capacity * sizeof(struct prepared);
    struct prepared *items = mmap(NULL, length, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(items != MAP_FAILED);
    for (size_t k = 0; k < devices; ++k)
        items[k] = prepare(host, (struct mount_step){NS_WRITE, dev[k], dev[k]}, 1, 0, NULL, 0);
    size_t count = devices;
    /* The optional merged-/usr aliases occur only immediately after /usr.
       Also accept a required /usr for the standalone Unix fixture. */
    int system = 0;
    for (int i = p->start; i < p->end;) {
        int slot = i;
        struct mount_step m;
        CHECK(count < capacity && next_mount(v, p->end, &i, &m));
        system = system_step(system, slot == p->start, m);
        struct vis_proof *pin = &pins[slot];
        items[count++] = prepare(host, m, null_mask(m), system, pin, 0);
        CHECK(!pin->link.held && !pin->file.held);
    }
    CHECK(!munmap(pins, (size_t)p->end * sizeof *pins));
    CHECK(!close(host));
    struct roots r = {.usr = -1};
    /* PID 1 needs a visible proc mount to create its own before pivot_root. */
    int proc = synthetic_fs("proc", NULL);
    protect(proc, MOUNT_ATTR_RDONLY, 0);
    int fs = synthetic_fs("tmpfs", "0755");
    CHECK(!syscall(SYS_move_mount, fs, "", AT_FDCWD, "/tmp", MOVE_MOUNT_F_EMPTY_PATH));
    close(fs);
    CHECK(!chdir("/tmp") && !syscall(SYS_pivot_root, ".", ".") && !syscall(SYS_umount2, ".", VIS_MNT_DETACH) &&
          !chdir("/"));
    r.view = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    CHECK(r.view >= 0);
    r.synthetic = mount_id(r.view);
    size_t bytes = (size_t)p->end * sizeof *r.masks;
    r.masks = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(r.masks != MAP_FAILED);
    attach(proc, target(&r, "/proc", 1, NULL));
    for (size_t k = 0; k < devices; ++k)
        project(&r, &items[k], NULL, 0);
    CHECK(!mkdir("/dev/pts", 0755) && !syscall(SYS_mount, "devpts", "/dev/pts", "devpts", (unsigned long)(MS_NOSUID | MS_NOEXEC),
                                             "newinstance,ptmxmode=0666,mode=0620"));
    CHECK(!symlink("pts/ptmx", "/dev/ptmx") && !symlink("/proc/self/fd", "/dev/fd") &&
          !symlink("fd/0", "/dev/stdin") && !symlink("fd/1", "/dev/stdout") &&
          !symlink("fd/2", "/dev/stderr"));
    attach(synthetic_fs("tmpfs", "1777"), target(&r, "/dev/shm", 1, NULL));
    project_plan(&r, items + devices, count - devices);
    for (size_t i = 0; i < r.count; i++) {
        int dir = r.masks[i].pinned;
        CHECK(dir >= 0 && mount_id(dir) == r.masks[i].id);
        protect(dir, MOUNT_ATTR_RDONLY, 0);
    }
    protect(r.view, MOUNT_ATTR_RDONLY, 0);
    verify_filesystem(&r, items + devices, count - devices);
    for (size_t k = devices; k < count; ++k)
        if (items[k].pinned >= 0)
            CHECK(!close(items[k].pinned));
    if (r.usr >= 0)
        CHECK(!close(r.usr));
    CHECK(!munmap(items, length) && !munmap(r.masks, bytes));
    int cwd = rooted(r.view, p->cwd, 1, O_DIRECTORY);
    if (cwd < 0)
        refused(10001, (unsigned)errno); /* cwd lookup, independent of source lines */
    CHECK(!fchdir(cwd) && !close(cwd) && !close(r.view));
}

static void map_one(const char *file, unsigned long id) {
    char text[64];
    int n = snprintf(text, sizeof text, "%lu %lu 1\n", id, id);
    int fd = open(file, O_WRONLY | O_CLOEXEC);
    CHECK(fd >= 0 && n > 0 && n < (int)sizeof text && write(fd, text, n) == n && !close(fd));
}
static void drop(void) {
    struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct empty[2] = {{0}};
    CHECK(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
    CHECK(!prctl(PR_SET_SECUREBITS, SECBIT_NOROOT | SECBIT_NOROOT_LOCKED, 0, 0, 0));
    CHECK(!prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0));
    for (int i = 0;; i++) {
        if (prctl(PR_CAPBSET_READ, i, 0, 0, 0) < 0) {
            CHECK(errno == EINVAL && i > 0);
            break;
        }
        CHECK(!prctl(PR_CAPBSET_DROP, i, 0, 0, 0));
    }
    CHECK(!syscall(SYS_capset, &h, empty));
}
/* Private single-threaded supervisors share the launch group. Only namespace
   PID 1 relays a group signal when the guest has its own session. */
static volatile sig_atomic_t destination;
/* Before the next supervisor exists, cancellation ends setup. Once forked,
   the child receives launch-group signals directly until it creates a session. */
void vis_supervising(void) { destination = -1; }
static void forward(int sig) {
    int saved = errno;
    int pid = destination;
    if (pid == 0 && sig != SIGWINCH) _exit(128 + sig);
    if (pid > 1 && kill(-pid, sig) && errno == ESRCH)
        kill(pid, sig);
    errno = saved;
}
static const int forwarded[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH};
static struct sigaction original[sizeof forwarded / sizeof *forwarded];
static sigset_t guest_mask;
static struct sigaction guest_chld;
int vis_private_signals(const sigset_t *mask) {
    sigset_t unblock;
    if (sigemptyset(&unblock) || sigaddset(&unblock, SIGCHLD) ||
        sigaction(SIGCHLD, NULL, &guest_chld)) return -1;
    struct sigaction sa = {.sa_handler = forward, .sa_flags = SA_RESTART};
    if (sigemptyset(&sa.sa_mask)) return -1;
    for (size_t i = 0; i < sizeof forwarded / sizeof *forwarded; ++i)
        if (sigaction(forwarded[i], &sa, &original[i]) || sigaddset(&unblock, forwarded[i]))
            return -1;
    guest_mask = *mask;
    sigset_t supervisor = *mask;
    if (sigdelset(&supervisor, SIGCHLD)) return -1;
    for (size_t i = 0; i < sizeof forwarded / sizeof *forwarded; ++i)
        if (sigdelset(&supervisor, forwarded[i])) return -1;
    return sigprocmask(SIG_SETMASK, &supervisor, NULL);
}
#include "close_interval.h"
static int reap(pid_t principal, int report) {
    int result = -1;
    if (report < 0) CHECK(!close_interval(0, ~0U));
    else CHECK(report == 3 && !close_interval(0, 2) && !close_interval(4, ~0U));
    for (;;) {
        /* Stop forwarding before waitpid makes the numeric PID reusable. */
        siginfo_t info = {0};
        if (waitid(P_ALL, 0, &info, WEXITED | WNOWAIT)) {
            if (errno == ECHILD && result >= 0) return result;
            if (errno == EINTR) continue;
            _exit(125);
        }
        if (info.si_pid == principal) vis_supervising();
        int status;
        pid_t pid = waitpid(info.si_pid, &status, 0);
        if (pid < 0 && errno == EINTR)
            continue;
        CHECK(pid > 0);
        if (pid == principal) {
            CHECK(WIFEXITED(status) || WIFSIGNALED(status));
            result = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
            if (report < 0) return result;
            ssize_t n;
            do n = write(report, &status, sizeof status);
            while (n < 0 && errno == EINTR);
            CHECK(n == sizeof status && !close(report));
            principal = -1;
        }
    }
}
static void arm_parent(int pidfd) {
    struct pollfd parent = {.fd = pidfd, .events = POLLIN};
    CHECK(!prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) && !poll(&parent, 1, 0));
    close(pidfd);
}
/* Install only in the principal, never in the namespace supervisors. */
static int deny_new_tasks(void) {
#if defined(__x86_64__)
    const unsigned arch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    const unsigned arch = AUDIT_ARCH_AARCH64;
#else
#error Unsupported Linux seccomp architecture
#endif
#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define DENY(nr) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)
    struct sock_filter code[] = {
        LOAD(arch), BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS), LOAD(nr),
#if defined(__x86_64__)
        /* x32 shares the x86-64 audit architecture. Do not admit its syscall table. */
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000U, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif
        DENY(SYS_clone), DENY(SYS_clone3),
#ifdef SYS_fork
        DENY(SYS_fork),
#endif
#ifdef SYS_vfork
        DENY(SYS_vfork),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
#undef DENY
#undef LOAD
    struct sock_fprog filter = {.len = sizeof code / sizeof code[0], .filter = code};
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &filter);
}
int vis_namespace_run(int n, char **v, int bridge, int pty, struct vis_proof *pins, int report) {
    struct ns_plan p;
    CHECK(parse_plan(v, n, bridge, &p));
    uid_t uid = geteuid();
    gid_t gid = getegid();
    CHECK(uid == getuid() && gid == getgid());
    CHECK(!unshare(CLONE_NEWUSER));
    int fd = open("/proc/self/setgroups", O_WRONLY | O_CLOEXEC);
    if (fd < 0 || write(fd, "deny", 4) != 4 || close(fd))
        refused(10003, (unsigned)errno);
    map_one("/proc/self/uid_map", uid);
    map_one("/proc/self/gid_map", gid);
    CHECK(!unshare(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | (p.offline ? CLONE_NEWNET : 0)));
    CHECK(!prctl(PR_SET_DUMPABLE, 0, 0, 0, 0));
    int parent = syscall(SYS_pidfd_open, getpid(), 0);
    CHECK(parent >= 0);
    struct sigaction saved, normal = {.sa_handler = SIG_DFL};
    CHECK(!sigemptyset(&normal.sa_mask) && !sigaction(SIGCHLD, &normal, &saved));
    pid_t init = fork();
    CHECK(init >= 0);
    if (init) {
        vis_supervising();
        drop();
        return reap(init, -1);
    }
    arm_parent(parent);
    CHECK(getpid() == 1);
    mode_t mask = umask(0);
    filesystem(v, &p, pins);
    umask(mask);
    drop();
    CHECK(!prctl(PR_SET_DUMPABLE, 0, 0, 0, 0));
    sigset_t handoff, prior;
    CHECK(!sigemptyset(&handoff));
    for (size_t i = 0; i < sizeof forwarded / sizeof *forwarded; ++i)
        CHECK(!sigaddset(&handoff, forwarded[i]));
    /* A same-group guest receives signals directly. Keep cancellation live
       until fork: a blocked pending signal is not inherited by the child. */
    int separate = p.session || pty;
    if (separate) CHECK(!sigprocmask(SIG_BLOCK, &handoff, &prior));
    /* In the shared group a cancellation aborts setup until PID 1 accepts
       readiness. The child cannot enter exec before that decision. */
    int ready[2], enter[2];
    char gate;
    if (!separate) CHECK(!pipe2(ready, O_CLOEXEC) && !pipe2(enter, O_CLOEXEC));
    pid_t guest = fork();
    CHECK(guest >= 0);
    if (guest) {
        if (!separate) {
            CHECK(!close(ready[1]));
            CHECK(read(ready[0], &gate, 1) == 1 && gate == 'R');
            CHECK(!close(ready[0]));
        }
        destination = separate ? guest : -1;
        /* Keep our reader until the write completes. An already dead guest
           cannot turn its own exit status into supervisor SIGPIPE. */
        if (!separate) CHECK(!vis_grant_entry(enter));
        if (separate) CHECK(!sigprocmask(SIG_SETMASK, &prior, NULL));
        _exit(reap(guest, report));
    }
    if (report >= 0) CHECK(!close(report));
    for (size_t i = 0; i < sizeof forwarded / sizeof *forwarded; ++i)
        CHECK(!sigaction(forwarded[i], &original[i], NULL));
    CHECK(!sigaction(SIGCHLD, &guest_chld, NULL));
    if (p.session || pty)
        CHECK(setsid() >= 0);
    if (pty) CHECK(!ioctl(STDIN_FILENO, TIOCSCTTY, 0));
    CHECK(!sigprocmask(SIG_SETMASK, &guest_mask, NULL));
    if (!separate) {
        CHECK(!close(ready[0]) && !close(enter[1]));
        CHECK(write(ready[1], "R", 1) == 1 && !close(ready[1]));
        CHECK(read(enter[0], &gate, 1) == 1 && gate == 'E' && !close(enter[0]));
    }
    if (p.no_tasks) {
        CHECK(!bridge && !pty && report < 0 && !deny_new_tasks());
        char *const env[] = {NULL};
        execve(p.command[0], p.command, env);
    } else {
        execvp(p.command[0], p.command);
    }
    _exit(errno == ENOENT ? 127 : 126);
}
