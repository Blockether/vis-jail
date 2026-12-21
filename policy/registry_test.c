#include "registry.h"
#include <sched.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach_time.h>
#endif

/* One synthetic, private tree and channel. Nothing here authorizes exec. */
#define T(s) ((Text){s, sizeof(s) - 1})
#define OWNER "0123456789abcdef0123456789abcdef"
#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "line %d: %s\n", __LINE__, #x);                                        \
            abort();                                                                               \
        }                                                                                          \
    } while (0)
static atomic_int pins, uses;
static unsigned generation = 1;
static int source;
struct NativeSeal {
    int entry, root, channel;
    unsigned generation;
    char image[5];
};
static void release(void *ctx, NativeSeal *s) {
    (void)ctx;
    int fds[] = {s->entry, s->root, s->channel};
    for (unsigned i = 0; i < 3; i++)
        if (fds[i] >= 0)
            CHECK(!close(fds[i]));
    free(s);
    atomic_fetch_sub(&pins, 1);
}
static NativeSeal *capture(void *ctx, const Snapshot *snapshot) {
    const Request *r = snapshot_request(snapshot);
    if (r->maps.n != 1 || r->policy->manifest.n != 1 || r->policy->mounts.n != 2 ||
        strcmp(r->argv.ptr[0].ptr, "/tool") || strcmp(r->cwd.ptr, "/work"))
        return NULL;
    NativeSeal *s = malloc(sizeof *s);
    if (!s)
        return NULL;
    atomic_fetch_add(&pins, 1);
    s->generation = *(unsigned *)ctx;
    s->entry = open("tool", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    s->root = open("work", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    s->channel = fcntl(r->maps.ptr[0].source, F_DUPFD_CLOEXEC, 3);
    if (s->entry < 0 || s->root < 0 || s->channel < 0 || pread(s->entry, s->image, 5, 0) != 5 ||
        memcmp(s->image, "fixed", 5)) {
        release(ctx, s);
        return NULL;
    }
    return s;
}
static int identity(int fd, const char *path, int other) {
    struct stat a, b;
    return !fstat(fd, &a) && !(path ? lstat(path, &b) : fstat(other, &b)) && a.st_dev == b.st_dev &&
           a.st_ino == b.st_ino && a.st_mode == b.st_mode;
}
static int current(void *ctx, const NativeSeal *s, const Snapshot *snapshot) {
    char now[6];
    int fd = snapshot_request(snapshot)->maps.ptr[0].source;
    return *(unsigned *)ctx == s->generation && identity(s->entry, "tool", -1) &&
           identity(s->root, "work", -1) && identity(s->channel, NULL, fd) &&
           pread(s->entry, now, 6, 0) == 5 && !memcmp(now, s->image, 5);
}
static int attempt(const Snapshot *s, NativeSeal *seal, void *arg) {
    CHECK(snapshot_binding(s)->grant == 2 && !memcmp(seal->image, "fixed", 5));
    atomic_fetch_add(&uses, 1);
    return arg ? -1 : 0;
}
static void file(const char *path, const char *bytes) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    CHECK(fd >= 0);
    CHECK(write(fd, bytes, 5) == 5);
    CHECK(!close(fd));
}
static uint64_t now_ms(void) {
#ifdef __APPLE__
    mach_timebase_info_data_t t;
    CHECK(!mach_timebase_info(&t));
    return (uint64_t)((__uint128_t)mach_absolute_time() * t.numer / t.denom / 1000000);
#else
    struct timespec t;
    CHECK(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
#endif
}
static void pause_ms(void) {
    struct timespec t = {0, 10000000};
    CHECK(!nanosleep(&t, NULL));
}
static Registry *reg;
static char id[33];
static Request q;
static Policy p;
static Binding b;
static Map map;
static uint64_t deadline;
static Text argv[2];
static Mount mounts[2];
static Entry entry;
static void reset(void) {
    argv[0] = T("/tool");
    argv[1] = T("ok");
    mounts[0] = (Mount){T("/tool"), argv[0], 1, 5};
    mounts[1] = (Mount){{0}, T("/work"), 3, 3};
    entry = (Entry){argv[0], 1, T(OWNER OWNER), 3};
    static const Ipc channel = {3, {0}, 100};
    map = (Map){source, 100};
    p = (Policy){.size = sizeof p,
                 .profile = 2,
                 .network = 1,
                 .lifecycle = 1,
                 .required = 0x4037,
                 .mounts = {mounts, 2},
                 .ipc = {&channel, 1},
                 .manifest = {&entry, 1},
                 .scripts = 3};
    q = (Request){.size = sizeof q,
                  .flags = 4,
                  .cwd = T("/work"),
                  .argv = {argv, 2},
                  .maps = {&map, 1},
                  .policy = &p};
    b = (Binding){T(OWNER), 1, 2, deadline, 100, 0};
}
static int prepare(char out[33]) {
    Offer offer = {2, 0x4037};
    Catalog c = {
#ifdef __APPLE__
        DARWIN_HOST,
#else
        LINUX_HOST,
#endif
        &offer, 1};
    return registry_prepare(reg, &c, &q, &b, out);
}
static void issue(void) {
    reset();
    CHECK(!prepare(id));
    CHECK(strlen(id) == 32 && strspn(id, "0123456789abcdef") == 32);
    p.context = (Text){id, 32};
}
static int claim(void) { return registry_claim(reg, &q, &b, attempt, NULL); }
#define MISS(...)                                                                                  \
    do {                                                                                           \
        issue();                                                                                   \
        int n = uses;                                                                              \
        __VA_ARGS__;                                                                               \
        CHECK(claim() != 0);                                                                       \
        reset();                                                                                   \
        p.context = (Text){id, 32};                                                                \
        CHECK(claim() != 0 && uses == n && !pins);                                                 \
    } while (0)

static atomic_int ready, go, wins;
static void *race(void *drop) {
    atomic_fetch_add(&ready, 1);
    while (!go)
        sched_yield();
    int rc = drop ? registry_discard(reg, p.context) : claim();
    if (!rc)
        atomic_fetch_add(&wins, 1);
    return NULL;
}
static void concurrent(int discard) {
    issue();
    ready = go = wins = 0;
    int before = uses;
    pthread_t threads[12];
    for (unsigned i = 0; i < 12; i++)
        CHECK(!pthread_create(&threads[i], NULL, race, discard && i % 2 ? &q : NULL));
    while (ready != 12)
        sched_yield();
    go = 1;
    for (unsigned i = 0; i < 12; i++)
        CHECK(!pthread_join(threads[i], NULL));
    CHECK(wins == 1 && !pins && claim() != 0);
    CHECK(uses == before + 1 || (discard && uses == before));
}
int main(void) {
    CHECK(!mkdir("work", 0700));
    file("tool", "fixed");
    file("channel", "local");
    file("other", "local");
    source = open("channel", O_RDONLY | O_CLOEXEC);
    CHECK(source >= 3 && source != 100);
    Sealer port = {&generation, capture, current, release};
    reg = registry_new(port);
    CHECK(reg);
    deadline = now_ms() + 60000;
    issue();
    Registry *foreign = registry_new(port);
    CHECK(foreign);
    CHECK(registry_claim(foreign, &q, &b, attempt, NULL) != 0);
    CHECK(registry_discard(foreign, p.context) != 0);
    CHECK(!claim() && uses == 1 && claim() != 0 && !pins);
    issue();
    CHECK(registry_claim(reg, &q, &b, attempt, &q) != 0);
    CHECK(uses == 2 && !pins && claim() != 0);
    MISS(b.owner = T("1123456789abcdef0123456789abcdef"));
    MISS(b.grant++);
    MISS(b.admission++);
    MISS(b.output++);
    MISS(b.deadline++);
    MISS(b.staged++);
    MISS(p.profile = 3);
    MISS(q.flags = 0);
    MISS(q.size = 0);
    MISS(p.required ^= 1);
    MISS(argv[1] = T("no"));
    MISS(q.argv.n = 0);
    MISS(q.argv.ptr = NULL);
    MISS(entry.evaluation = 2);
    MISS(entry.digest = T(OWNER));
    MISS(mounts[0].source = T("/other"));
    MISS(map.target++);
    MISS(generation++);
    issue();
    CHECK(!rename("work", "saved"));
    CHECK(!mkdir("work", 0700));
    CHECK(claim() != 0);
    CHECK(!rmdir("work") && !rename("saved", "work"));
    CHECK(claim() != 0 && !pins);
    issue();
    CHECK(!rename("tool", "old"));
    file("tool", "fixed");
    CHECK(claim() != 0);
    CHECK(!rename("old", "tool"));
    CHECK(claim() != 0 && !pins);
    issue();
    file("tool", "other");
    CHECK(claim() != 0);
    file("tool", "fixed");
    CHECK(claim() != 0 && !pins);
    issue();
    int tmp = open("other", O_RDONLY);
    CHECK(tmp >= 0 && dup2(tmp, source) == source && !close(tmp));
    CHECK(claim() != 0 && !pins);
    tmp = open("channel", O_RDONLY);
    CHECK(tmp >= 0 && dup2(tmp, source) == source && !close(tmp));
    CHECK(claim() != 0);
    for (int i = 0; i < 12; i++)
        concurrent(i % 2);
    issue();
    registry_free(reg);
    reg = foreign;
    CHECK(!pins && claim() != 0);
    reset();
    char ids[8][33];
    for (unsigned i = 0; i < 8; i++)
        CHECK(!prepare(ids[i]));
    CHECK(prepare(id) != 0 && !id[0] && pins == 8);
    for (unsigned i = 0; i < 8; i++) {
        Text key = {ids[i], 32};
        CHECK(!registry_discard(reg, key));
        CHECK(registry_discard(reg, key) != 0);
    }
    CHECK(!pins);
    reset();
    b.deadline = now_ms();
    CHECK(prepare(id) != 0 && !id[0] && !pins);
    file("tool", "other");
    reset();
    CHECK(prepare(id) != 0 && !id[0] && !pins);
    file("tool", "fixed");
    deadline = now_ms() + 100;
    issue();
    for (int i = 0; i < 300 && pins; i++)
        pause_ms();
    CHECK(!pins && claim() != 0);
    registry_free(reg);
    CHECK(!close(source));
    puts("P3/P9 synthetic registry: 12 races, stale claims, expiry and cleanup passed");
    return 0;
}
