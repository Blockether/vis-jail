#include "policy.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#define T(s) ((Text){s, sizeof(s) - 1})
#define F(i) (UINT64_C(1) << (i))
#define RX (F(0) | F(1) | F(2) | F(14))
#define OWNER "0123456789abcdef0123456789abcdef"
#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "failure at %d: %s\n", __LINE__, #x);                                  \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)
#define NO(...)                                                                                    \
    do {                                                                                           \
        __VA_ARGS__;                                                                               \
        CHECK(!confined_copy(&c, &r, &b));                                                         \
        reset();                                                                                   \
        neg++;                                                                                     \
    } while (0)
static Catalog c;
static Offer offers[3];
static Request r;
static Policy p;
static Binding b;
static Text args[4097], env[2];
static Mount mounts[3];
static Entry entries[2];
static Ipc channel;
static Map maps[65];
static Op ops[65];
static char path[16];
static Mask masks[2];
static void reset(void) {
    strcpy(path, "/bin/tool");
    args[0] = (Text){path, 9};
    args[1] = (Text){0};
    env[0] = T("LANG=C");
    env[1] = T("TERM=dumb");
    mounts[0] = (Mount){T("/pinned"), args[0], 1, 5};
    mounts[1] = (Mount){{0}, T("/work"), 3, 3};
    entries[0] = (Entry){args[0], 1, T(OWNER OWNER), 1};
    offers[0] = (Offer){4, RX | F(3) | F(4) | F(5) | F(6) | F(7)};
    offers[1] = (Offer){0};
    c = (Catalog){DARWIN_HOST, offers, 2};
    p = (Policy){.size = sizeof p,
                 .profile = 4,
                 .network = 1,
                 .lifecycle = 1,
                 .required = RX,
                 .mounts = {mounts, 2},
                 .manifest = {entries, 1},
                 .scripts = 1};
    r = (Request){.size = sizeof r,
                  .flags = 4,
                  .cwd = T("/work"),
                  .argv = {args, 2},
                  .env = {env, 2},
                  .policy = &p};
    b = (Binding){T(OWNER), 1, 2, 3, 4, 0};
    maps[0] = (Map){7, 9};
    maps[1] = (Map){8, 10};
    ops[0] = (Op){2, 0, 077, 0};
    channel = (Ipc){3, {0}, 9};
    masks[0] = (Mask){T("/work/private"), 3};
}
static void runtime(void) {
    p.scripts = 3;
    entries[0].evaluation = 3;
    p.profile = offers[0].profile = 2;
    r.maps = (MapList){maps, 1};
    p.ipc = (IpcList){&channel, 1};
    p.required |= F(4) | F(5);
}
static void windows(void) {
    runtime();
    c.platform = WINDOWS_HOST;
    c.count = 1;
    b.staged = 1;
    maps[0].source = 9;
    mounts[0].source = T("C:/app");
    mounts[0].target = entries[0].path = args[0] = T("C:/app/tool.exe");
    r.cwd = mounts[1].target = T("C:/work");
}
static int good(void) {
    Snapshot *s = confined_copy(&c, &r, &b);
    if (!s)
        return 0;
    snapshot_free(s);
    return 1;
}

static int limits(void) {
    reset();
    static char value[65536];
    static Text many[4096];
    memset(value, 'v', sizeof value);
    r.policy = NULL;
    r.flags = 0;
    r.env = (TextList){0};
    for (int i = 0; i < 65; i++)
        maps[i] = (Map){i + 3, i + 90};
    r.maps = (MapList){maps, 64};
    Snapshot *mapped = solo_copy(&c, &r);
    CHECK(mapped);
    snapshot_free(mapped);
    r.maps.n++;
    CHECK(!solo_copy(&c, &r));
    r.maps = (MapList){0};
    many[0] = args[0];
    r.argv = (TextList){many, 4096};
    Snapshot *s = solo_copy(&c, &r);
    CHECK(s);
    snapshot_free(s);
    r.env = (TextList){env, 1};
    CHECK(!solo_copy(&c, &r));
    r.env = (TextList){0};
    for (unsigned i = 1; i <= 16; i++)
        many[i] = (Text){value, 65535};
    many[17] = (Text){value, 2};
    r.argv.n = 18;
    s = solo_copy(&c, &r);
    CHECK(s);
    snapshot_free(s);
    many[17].n++;
    CHECK(!solo_copy(&c, &r));
    many[1].n++;
    r.argv.n = 2;
    CHECK(!solo_copy(&c, &r));
    return 0;
}

static int confined_limit(void) {
    reset();
    static char value[65535], paths[2100][20];
    static Entry list[2101];
    static Text vector[18];
    memset(value, 'v', sizeof value);
    list[0] = entries[0];
    vector[0] = args[0];
    mounts[2] = (Mount){T("/deps"), T("/lib"), 2, 5};
    p.mounts.n = 3;
    size_t total = r.cwd.n + args[0].n + b.owner.n + 32;
    for (unsigned i = 0; i < 3; i++)
        total += mounts[i].source.n + mounts[i].target.n;
    for (unsigned i = 0; i < 2; i++)
        total += env[i].n;
    for (unsigned i = 0; i < 2100; i++) {
        int n = snprintf(paths[i], sizeof paths[i], "/lib/%u", i);
        CHECK(n > 0 && n < 20);
        list[i + 1] = (Entry){{paths[i], (uint32_t)n}, 4, T(OWNER OWNER), 1};
    }
    for (unsigned i = 0; i < 2101; i++)
        total += list[i].path.n + list[i].digest.n;
    p.manifest = (EntryList){list, 2101};
    unsigned n = 1;
    while (total < 1048576) {
        uint32_t len = 1048576 - total > 65534 ? 65534 : (uint32_t)(1048576 - total);
        CHECK(n < 18);
        vector[n++] = (Text){value, len};
        total += len;
    }
    r.argv = (TextList){vector, n};
    Snapshot *s = confined_copy(&c, &r, &b);
    CHECK(s);
    CHECK(snapshot_executable(s, T("/lib/0")));
    CHECK(!snapshot_executable(s, T("/lib/unlisted")));
    CHECK(!snapshot_executable(s, T("/lib/0/other")));
    CHECK(!snapshot_executable(s, T("/lib")));
    snapshot_free(s);
    vector[n - 1].n++;
    CHECK(!good());
    return 0;
}

static int isolated(void) {
    reset();
    r.flags = 0;
    r.policy = NULL;
    r.maps = (MapList){maps, 2};
    Snapshot *s = solo_copy(&c, &r);
    CHECK(s);
    snapshot_free(s);
    maps[1].target = 9;
    CHECK(!solo_copy(&c, &r));
    maps[1] = (Map){9, 7};
    CHECK(!solo_copy(&c, &r));
    reset();
    mounts[0] = (Mount){T("/pinned"), T("/bin"), 2, 5};
    entries[1] = (Entry){T("/bin/lib"), 4, T(OWNER OWNER), 1};
    p.manifest.n = 2;
    CHECK(good());
    entries[1].path = entries[0].path;
    CHECK(!good());
    reset();
    Ipc ipc = {1, T("/work/private/sock"), 0};
    p.ipc = (IpcList){&ipc, 1};
    p.required |= F(4) | F(3);
    CHECK(good());
    p.masks = (MaskList){masks, 1};
    masks[0].rights = 2;
    CHECK(good());
    masks[0].rights = 1;
    CHECK(!good());
    ipc.kind = 2;
    CHECK(good());
    masks[0].rights = 2;
    CHECK(!good());
    return 0;
}
int main(void) {
    CHECK(!isolated());
    CHECK(!limits());
    CHECK(!confined_limit());
    int neg = 0;
    reset();
    CHECK(good());
    for (unsigned i = 1; i <= 5; i++) {
        reset();
        p.profile = offers[0].profile = i;
        if (i == 1)
            offers[0].features = p.required = RX | F(11);
        if (i == 2)
            runtime();
        CHECK(good());
    }
    reset();
    runtime();
    Snapshot *s = confined_copy(&c, &r, &b);
    CHECK(s);
    path[1] = 'x';
    maps[0].source = 99;
    channel.target = 99;
    b.grant = 99;
    env[0] = T("BAD=1");
    const Request *q = snapshot_request(s);
    CHECK(!strcmp(q->argv.ptr[0].ptr, "/bin/tool") && !strcmp(q->env.ptr[0].ptr, "LANG=C"));
    CHECK(q->maps.ptr[0].source == 7 && q->policy->ipc.ptr[0].target == 9 &&
          snapshot_binding(s)->grant == 2);
    snapshot_free(s);
    reset();
    windows();
    CHECK(good());
    reset();
    c.platform = LINUX_HOST;
    CHECK(good());
    reset();
    NO(r.size--);
    NO(p.size++);
    NO(r.flags = 0);
    NO(r.flags = 8);
    NO(r.policy = NULL);
    NO(p.profile = 0);
    NO(p.context = T(OWNER));
    NO(b.owner = T("x"));
    NO(b.admission = 0);
    NO(b.deadline = 0);
    NO(b.output = 0);
    NO(b.staged = 1);
    NO(c.count = 0);
    NO(offers[1] = offers[0]);
    NO(offers[1].profile = 6);
    NO(offers[0].features |= F(63));
    NO(p.required = 0);
    NO(p.required ^= F(2));
    NO(p.required |= F(13));
    NO(offers[0].features = RX; offers[1] = (Offer){4, RX | F(7)}; offers[1].features ^= F(2);
       p.required |= F(7));
    NO(r.argv.n = 4097);
    NO(r.argv.ptr = NULL);
    NO(r.env.n = 0);
    NO(args[1] = T(""));
    NO(args[1] = T("a\0b"));
    NO(args[1] = T("\xed\xa0\x80"));
    NO(args[1] = T("\xf4\x90\x80\x80"));
    NO(args[1] = T("\xc0\x80"));
    NO(args[1] = T("\xe0"));
    NO(env[1] = T("LANG=C.UTF-8"));
    NO(env[1] = T("LD_PRELOAD=x"));
    NO(env[1] = T("TOKEN=x"));
    NO(r.cwd = T("/work/../x"));
    NO(r.cwd = T("/work//x"));
    NO(r.cwd = T("work"));
    r.flags = 5;
    r.rows = 24;
    r.cols = 80;
    p.required |= F(7);
    CHECK(good());
    NO(r.flags = 7);
    NO(r.rows = 1);
    NO(r.flags = 5; r.cols = 65536; r.rows = 1; p.required |= F(7));
    NO(r.flags = 5; r.rows = r.cols = 1);
    NO(runtime(); p.scripts = 1; entries[0].evaluation = 1);
    NO(mounts[0].kind = 2);
    NO(mounts[0] = (Mount){T("/pinned"), T("/bin"), 2, 5}; r.cwd = args[0]);
    NO(mounts[0] = (Mount){T("/pinned"), T("/bin"), 2, 5}; r.cwd = T("/bin/tool/child"));
    NO(mounts[0] = (Mount){T("/pinned"), T("/bin"), 2, 5}; channel = (Ipc){1, args[0], 0};
       p.ipc = (IpcList){&channel, 1}; p.required |= F(4));
    NO(channel = (Ipc){2, T("/work/socket"), 0}; p.ipc = (IpcList){&channel, 1}; p.required |= F(4);
       r.cwd = T("/work/socket/d"));
    NO(mounts[2] = (Mount){T("/shared"), T("/data"), 2, 3}; p.mounts.n = 3;
       channel = (Ipc){2, T("/data/socket"), 0}; p.ipc = (IpcList){&channel, 1};
       p.required |= F(4));
    NO(runtime(); r.maps.n = 2);
    NO(runtime(); channel.target = 8);
    NO(runtime(); p.ipc = (IpcList){0});
    NO(runtime(); maps[0].target = 1);
    NO(runtime(); r.maps.n = 2; maps[1].target = 9);
    NO(runtime(); r.maps.n = 2; maps[1] = (Map){9, 7});
    NO(r.ops = (OpList){ops, 65});
    NO(r.maps = (MapList){maps, 65});
    NO(r.ops = (OpList){ops, 1}; ops[0].hard = 1; p.required |= F(6));
    NO(r.ops = (OpList){ops, 1}; ops[0] = (Op){3, 4, 9, 1}; p.required |= F(6));
    NO(mounts[0].rights = 7);
    NO(mounts[0].rights = 4);
    NO(mounts[1].source = T("/other"));
    NO(mounts[0].target = T("/work/x"));
    NO(p.masks = (MaskList){masks, 1}; p.required |= F(3); masks[0] = (Mask){args[0], 4});
    NO(entries[0].kind = 2);
    NO(entries[0].digest = T("bad"));
    NO(entries[0].evaluation = 2);
    NO(entries[1] = entries[0]; p.manifest.n = 2);
    NO(p.scripts = 2);
    NO(p.scripts = 0);
    NO(p.network = 2);
    NO(p.network = 3);
    NO(p.lifecycle = 0);
    NO(windows(); b.staged = 0);
    NO(windows(); maps[0].source = 8);
    NO(windows(); r.cwd = T("C:/work/nul"));
    NO(windows(); r.cwd = T("C:/work/nul .txt"));
    NO(windows(); r.cwd = T("C:/work/com1  .log"));
    NO(windows(); r.cwd = T("C:/work/alias:stream"));
    CHECK(!solo_copy(&c, &r));
    r.policy = NULL;
    r.flags = 1;
    r.cols = 80;
    r.rows = 24;
    r.maps = (MapList){maps, 1};
    r.ops = (OpList){ops, 1};
    s = solo_copy(&c, &r);
    CHECK(s && !snapshot_binding(s));
    snapshot_free(s);
    CHECK(!confined_copy(&c, &r, NULL));
    c.platform = WINDOWS_HOST;
    CHECK(!solo_copy(&c, &r));
    printf("%d rejection cases plus profiles, copy and solo checks\n", neg);
    return 0;
}
