/* Internal launch plan. Borrowed strings live until exec. No filesystem effects. */
#ifndef VIS_NAMESPACE_PLAN_H
#define VIS_NAMESPACE_PLAN_H
#include <stddef.h>
#include <string.h>

enum action { NS_READ, NS_REQUIRE_READ, NS_WRITE, NS_LINK, NS_HIDE, NS_DENY, NS_LOCK };
struct mount_step {
    enum action action;
    const char *source, *target;
};
struct ns_plan {
    int session, offline, no_tasks, start, end;
    const char *cwd;
    char **command;
};
/* Mount operands are canonical spellings. cwd has separate rules below. */
static int clean_path(const char *s) {
    if (!s || *s != '/')
        return 0;
    if (!s[1])
        return 1;
    while (*s) {
        const char *p = ++s;
        while (*s && *s != '/')
            ++s;
        if (p == s || (s - p == 1 && *p == '.') || (s - p == 2 && !memcmp(p, "..", 2)))
            return 0;
    }
    return 1;
}
static int take(char **v, int n, int *i, const char *word) {
    if (*i >= n || strcmp(v[*i], word))
        return 0;
    ++*i;
    return 1;
}
static int beneath(const char *s, const char *prefix) {
    size_t n = strlen(prefix);
    return !strncmp(s, prefix, n) && (!s[n] || s[n] == '/');
}
static int engine_path(const char *s) {
    return !strcmp(s, "/") || beneath(s, "/proc") || beneath(s, "/dev");
}
static inline int null_mask(struct mount_step m) {
    return m.action == NS_READ && !strcmp(m.source, "/dev/null") && strcmp(m.source, m.target);
}
static int next_mount(char **v, int n, int *i, struct mount_step *m) {
    enum action a;
    if (take(v, n, i, "--ro-bind-try"))
        a = NS_READ;
    else if (take(v, n, i, "--ro-bind"))
        a = NS_REQUIRE_READ;
    else if (take(v, n, i, "--bind-try"))
        a = NS_WRITE;
    else if (take(v, n, i, "--symlink"))
        a = NS_LINK;
    else if (take(v, n, i, "--deny-write"))
        a = NS_DENY;
    else if (take(v, n, i, "--tmpfs"))
        a = NS_HIDE;
    else if (take(v, n, i, "--remount-ro"))
        a = NS_LOCK;
    else
        return 0;
    const char *src = NULL;
    if (a != NS_HIDE && a != NS_DENY && a != NS_LOCK) {
        if (*i >= n || !clean_path(v[*i]))
            return 0;
        src = v[(*i)++];
    }
    if (*i >= n || !clean_path(v[*i]))
        return 0;
    const char *dst = v[(*i)++];
    if (engine_path(dst) && !(a == NS_LOCK && !strcmp(dst, "/")))
        return 0;
    if (src && a != NS_LINK && strcmp(src, dst) && !(a == NS_READ && !strcmp(src, "/dev/null")))
        return 0;
    if ((a == NS_WRITE || a == NS_LINK) && !strcmp(dst, "/usr")) return 0;
    *m = (struct mount_step){a, src, dst};
    return 1;
}
/* The trusted compiler emits mask locks in exactly the order of its tmpfs mounts. */
static int parse_plan(char **v, int n, int bridge, struct ns_plan *out) {
    struct ns_plan p = {0};
    int i = 0, masks = 0, locking = 0, restrictions = 0;
    const char *head[] = {
        "visjail", "--die-with-parent", "--unshare-pid", "--proc", "/proc", "--dev", "/dev"};
    if (!v || !out || n <= 0)
        return 0;
    for (int k = 0; k < n; ++k)
        if (!v[k])
            return 0;
    for (size_t k = 0; k < sizeof head / sizeof *head; ++k)
        if (!take(v, n, &i, head[k]))
            return 0;
    p.session = take(v, n, &i, "--new-session");
    p.no_tasks = take(v, n, &i, "--leaf-no-tasks");
    int cursor = p.start = i;
    for (;;) {
        struct mount_step m;
        if (!locking && take(v, n, &i, "--unshare-net")) {
            if (bridge)
                return 0;
            p.offline = locking = 1;
            p.end = i - 1;
        }
        int before = i;
        if (!next_mount(v, n, &i, &m))
            return 0;
        if (m.action != NS_LOCK) {
            if (locking)
                return 0;
            if (m.action == NS_DENY || m.action == NS_HIDE || null_mask(m)) restrictions = 1;
            else if (restrictions) return 0;
            masks += m.action == NS_HIDE;
            continue;
        }
        if (!locking) {
            locking = 1;
            p.end = before;
        }
        if (!strcmp(m.target, "/")) {
            if (masks)
                return 0;
            break;
        }
        if (!masks)
            return 0;
        struct mount_step prior;
        do {
            if (!next_mount(v, p.end, &cursor, &prior))
                return 0;
        } while (prior.action != NS_HIDE);
        if (strcmp(prior.target, m.target))
            return 0;
        --masks;
    }
    /* Linux resolves cwd in the finished view, not as a mount operand.
       Do not erase dot components before resolving symlinks. */
    if (!take(v, n, &i, "--chdir") || i >= n || v[i][0] != '/')
        return 0;
    p.cwd = v[i++];
    if (!take(v, n, &i, "--") || i >= n || !v[i][0])
        return 0;
    if (p.no_tasks && (bridge || !p.offline || p.session || i != n - 1 ||
                       !clean_path(p.cwd) || !clean_path(v[i]) || !strcmp(v[i], "/")))
        return 0;
    p.command = v + i;
    *out = p;
    return 1;
}
#endif
