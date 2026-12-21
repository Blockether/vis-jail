#include "policy.h"
#include <stdlib.h>
#include <string.h>

enum { MAX_BYTES = 1048576, MAX_ITEMS = 4096, MAX_ACTIONS = 64, PTY = 1, MERGE = 2, CONFINED = 4 };
struct Snapshot {
    Request request;
    Policy policy;
    Binding binding;
    void *owned[9];
    uint32_t used, items, bytes, used_chars;
    /* Two texts per element at most, plus cwd and binding owner. */
    char strings[MAX_BYTES + 2 * MAX_ITEMS + 2];
};
void snapshot_free(Snapshot *s) {
    if (!s)
        return;
    for (uint32_t i = 0; i < s->used; i++)
        free(s->owned[i]);
    free(s);
}
const Request *snapshot_request(const Snapshot *s) { return &s->request; }
const Binding *snapshot_binding(const Snapshot *s) {
    return s->request.policy ? &s->binding : NULL;
}
static int vector(Snapshot *s, const void *ptr, uint32_t n, size_t width, void **out) {
    *out = NULL;
    if (!n)
        return !ptr;
    if (!ptr || n > MAX_ITEMS - s->items || s->used >= 9)
        return 0;
    void *copy = malloc(n * width);
    if (!copy)
        return 0;
    memcpy(copy, ptr, n * width);
    s->owned[s->used++] = copy;
    s->items += n;
    *out = copy;
    return 1;
}
static int utf8(const unsigned char *p, uint32_t n) {
    for (uint32_t i = 0; i < n;) {
        unsigned c = p[i++];
        if (!c)
            return 0;
        if (c < 128)
            continue;
        if (c < 194 || c > 244)
            return 0;
        unsigned more = c < 224 ? 1 : c < 240 ? 2 : 3;
        if (more > n - i)
            return 0;
        if ((c == 224 && p[i] < 160) || (c == 237 && p[i] >= 160) || (c == 240 && p[i] < 144) ||
            (c == 244 && p[i] >= 144))
            return 0;
        while (more--)
            if ((p[i++] & 192) != 128)
                return 0;
    }
    return 1;
}
static int text(Snapshot *s, Text *t) {
    if (!t->n)
        return !t->ptr;
    if (!t->ptr || t->n > 65535 || t->n > MAX_BYTES - s->bytes ||
        t->n + 1 > sizeof s->strings - s->used_chars)
        return 0;
    char *p = s->strings + s->used_chars;
    memcpy(p, t->ptr, t->n);
    p[t->n] = 0;
    if (!utf8((unsigned char *)p, t->n))
        return 0;
    s->bytes += t->n;
    s->used_chars += t->n + 1;
    t->ptr = p;
    return 1;
}
#define COPY(field, type, name)                                                                    \
    if (!vector(s, (field).ptr, (field).n, sizeof(type), &tmp))                                    \
        return 0;                                                                                  \
    type *name = tmp;                                                                              \
    (field).ptr = name
static int copy_all(Snapshot *s, const Request *in, const Binding *binding) {
    void *tmp;
    Request *r = &s->request;
    *r = *in;
    if (r->ops.n > MAX_ACTIONS || r->maps.n > MAX_ACTIONS || !text(s, &r->cwd))
        return 0;
    COPY(r->argv, Text, args);
    COPY(r->env, Text, env);
    COPY(r->ops, Op, ops);
    COPY(r->maps, Map, maps);
    for (uint32_t i = 0; i < r->argv.n; i++)
        if (!text(s, &args[i]))
            return 0;
    for (uint32_t i = 0; i < r->env.n; i++)
        if (!text(s, &env[i]))
            return 0;
    if (!binding)
        return 1;
    s->binding = *binding;
    if (!text(s, &s->binding.owner))
        return 0;
    Policy *p = &s->policy;
    *p = *r->policy;
    r->policy = p;
    if (p->context.n || p->context.ptr || p->endpoints.n > 2)
        return 0;
    COPY(p->mounts, Mount, m);
    COPY(p->masks, Mask, k);
    COPY(p->ipc, Ipc, c);
    COPY(p->endpoints, Endpoint, e);
    COPY(p->manifest, Entry, a);
    for (uint32_t i = 0; i < p->mounts.n; i++)
        if (!text(s, &m[i].source) || !text(s, &m[i].target))
            return 0;
    for (uint32_t i = 0; i < p->masks.n; i++)
        if (!text(s, &k[i].target))
            return 0;
    for (uint32_t i = 0; i < p->ipc.n; i++)
        if (!text(s, &c[i].path))
            return 0;
    for (uint32_t i = 0; i < p->endpoints.n; i++)
        if (!text(s, &e[i].peer))
            return 0;
    for (uint32_t i = 0; i < p->manifest.n; i++)
        if (!text(s, &a[i].path) || !text(s, &a[i].digest))
            return 0;
    /* Owner is already counted. Reserve the distinct launch context. */
    return s->bytes <= MAX_BYTES - 32;
}
#undef COPY

static int hex(Text t, uint32_t n) { return t.n == n && strspn(t.ptr, "0123456789abcdef") == n; }
static int equal(Text a, Text b) { return a.n == b.n && (!a.n || !memcmp(a.ptr, b.ptr, a.n)); }
static int below(Text root, Text path) {
    return root.n < path.n && path.ptr[root.n] == '/' && !memcmp(root.ptr, path.ptr, root.n);
}
/* Restricted syntax, not a proof of object identity. Windows uses canonical
 * uppercase drive and lowercase ASCII components, slash separators. */
static int path_ok(Text t, int win) {
    if (!t.n)
        return 0;
    const char *p = t.ptr;
    if (win) {
        if (t.n < 4 || p[0] < 'A' || p[0] > 'Z' || p[1] != ':')
            return 0;
        p += 2;
    }
    if (*p++ != '/')
        return 0;
    for (;;) {
        size_t n = strcspn(p, "/");
        if (!n || (n == 1 && *p == '.') || (n == 2 && !memcmp(p, "..", 2)))
            return 0;
        if (win) {
            size_t base = strcspn(p, "./");
            /* Do not admit device stems padded before an extension. */
            if (base && p[base - 1] == ' ')
                return 0;
            if (p[n - 1] == '.' || p[n - 1] == ' ' ||
                strspn(p, "abcdefghijklmnopqrstuvwxyz0123456789_-. ") < n)
                return 0;
            if ((base == 3 && (!memcmp(p, "con", 3) || !memcmp(p, "prn", 3) ||
                               !memcmp(p, "aux", 3) || !memcmp(p, "nul", 3))) ||
                (base == 4 && (!memcmp(p, "com", 3) || !memcmp(p, "lpt", 3)) && p[3] >= '0' &&
                 p[3] <= '9'))
                return 0;
        } else
            for (size_t j = 0; j < n; j++)
                if ((unsigned char)p[j] < 32 || strchr("\\*?[]", p[j]))
                    return 0;
        if (!p[n])
            return 1;
        p += n + 1;
    }
}
static int environment(TextList vars, int win) {
    unsigned seen = 0;
    for (uint32_t i = 0; i < vars.n; i++) {
        Text v = vars.ptr[i];
        if (!v.n)
            return 0;
        unsigned bit = 0;
        if (!strcmp(v.ptr, "LANG=C") || !strcmp(v.ptr, "LANG=C.UTF-8"))
            bit = 1;
        else if (!strcmp(v.ptr, "LC_ALL=C"))
            bit = 2;
        else if (!strcmp(v.ptr, "TERM=dumb"))
            bit = 4;
        else if (!strncmp(v.ptr, "HOME=", 5) && path_ok((Text){v.ptr + 5, v.n - 5}, win))
            bit = 8;
        else if (!strncmp(v.ptr, "TMPDIR=", 7) && path_ok((Text){v.ptr + 7, v.n - 7}, win))
            bit = 16;
        if (!bit || (bit & seen))
            return 0;
        seen |= bit;
    }
    return 1;
}
static int operation(Op o, enum Platform platform) {
    int win = platform == WINDOWS_HOST, linux_host = platform == LINUX_HOST;
    switch (o.kind) {
    case 1:
        return !o.target && !o.value && !o.hard;
    case 2:
        return !win && !o.target && o.value >= 0 && o.value <= 0777 && !o.hard;
    case 3:
        if (o.value < 0 || o.value > o.hard)
            return 0;
        if (win) {
            if (!o.value || o.value != o.hard)
                return 0;
            switch (o.target) {
            case 0:
                return o.value <= INT64_MAX / 10000000;
            case 2:
            case 9:
                return 1;
            case 6:
                return o.value <= UINT32_MAX;
            default:
                return 0;
            }
        }
        return o.target == 0 || o.target == 1 || o.target == 4 ||
               o.target == (linux_host ? 7 : 8) || o.target == (linux_host ? 9 : 5);
    case 4:
        return !win && !o.value && !o.hard && o.target > 0 && o.target <= 31 && o.target != 9 &&
               o.target != (linux_host ? 19 : 17);
    case 5:
        return !o.target && !o.hard && o.value > 0 && o.value <= 19;
    default:
        return 0;
    }
}
static int common(const Request *r, enum Platform platform) {
    int win = platform == WINDOWS_HOST;
    if (!r->argv.n || !path_ok(r->argv.ptr[0], win) || !path_ok(r->cwd, win) ||
        !environment(r->env, win))
        return 0;
    if (r->flags & PTY) {
        if ((r->flags & MERGE) || !r->rows || !r->cols || r->rows > 65535 || r->cols > 65535)
            return 0;
    } else if (r->rows || r->cols)
        return 0;
    for (uint32_t i = 0; i < r->ops.n; i++) {
        Op o = r->ops.ptr[i];
        if (!operation(o, platform))
            return 0;
        for (uint32_t j = 0; j < i; j++) {
            Op other = r->ops.ptr[j];
            if (other.kind == o.kind &&
                (other.target == o.target ||
                 (win && o.kind == 3 &&
                  ((o.target == 2 && other.target == 9) || (o.target == 9 && other.target == 2)))))
                return 0;
        }
    }
    for (uint32_t i = 0; i < r->maps.n; i++) {
        Map m = r->maps.ptr[i];
        if (m.source < 3 || m.target < 3 || (win ? m.source != m.target : m.source == m.target))
            return 0;
        for (uint32_t j = 0; j < i; j++) {
            Map a = r->maps.ptr[j];
            if (a.source == m.source || a.target == m.target || a.source == m.target ||
                a.target == m.source)
                return 0;
        }
    }
    return 1;
}

enum { LEAF = 1, RUNTIME, SHELL, PROGRAM, EXTENSION };
enum { FILE_PIN = 1, TREE, SCRATCH };
enum { READ = 1, WRITE = 2, EXEC = 4 };
static int covers(Mount m, Text t) {
    return equal(m.target, t) || (m.kind != FILE_PIN && below(m.target, t));
}
static int denied(const Policy *p, Text t, unsigned rights) {
    for (uint32_t i = 0; i < p->masks.n; i++) {
        Mask k = p->masks.ptr[i];
        if ((k.rights & rights) && (equal(k.target, t) || below(k.target, t)))
            return 1;
    }
    return 0;
}
/* A tree is an upper bound, not an executable set. Never translate its
 * EXEC bit to recursive OS execute rights. Only these immutable entries
 * can be candidates for executable mappings, subject to OS identity pins. */
static const Entry *listed(const Policy *p, Text path) {
    for (uint32_t i = 0; i < p->manifest.n; i++) {
        const Entry *e = &p->manifest.ptr[i];
        if (e->kind >= 1 && e->kind <= 4 && equal(e->path, path))
            return e;
    }
    return NULL;
}
const Entry *snapshot_executable(const Snapshot *s, Text path) {
    if (!s || !s->request.policy || !path.ptr || !path.n || path.n > 65535)
        return NULL;
    return listed(&s->policy, path);
}
static int grants(const Policy *p, Text t, unsigned rights, int directory) {
    if (((rights & EXEC) && !listed(p, t)) || denied(p, t, rights))
        return 0;
    for (uint32_t i = 0; i < p->mounts.n; i++) {
        Mount m = p->mounts.ptr[i];
        if (!covers(m, t) || (m.rights & rights) != rights)
            continue;
        if (directory ? m.kind == FILE_PIN : (m.kind != FILE_PIN && equal(m.target, t)))
            continue;
        return 1;
    }
    return 0;
}
static int access_ok(const Request *r, int win) {
    const Policy *p = r->policy;
    unsigned scratch = 0;
    for (uint32_t i = 0; i < p->mounts.n; i++) {
        Mount m = p->mounts.ptr[i];
        if (!path_ok(m.target, win) || m.kind < 1 || m.kind > 3 || !m.rights || m.rights > 7)
            return 0;
        if ((m.rights & EXEC) && m.rights != (READ | EXEC))
            return 0;
        if (m.kind == SCRATCH) {
            if (m.source.n || m.rights != (READ | WRITE))
                return 0;
            scratch++;
        } else if (!path_ok(m.source, win) ||
                   (p->profile == LEAF && (m.kind != FILE_PIN || m.rights != (READ | EXEC))))
            return 0;
        for (uint32_t j = 0; j < i; j++) {
            Mount a = p->mounts.ptr[j];
            if (equal(m.target, a.target) || below(m.target, a.target) || below(a.target, m.target))
                return 0;
            if (m.source.n && a.source.n &&
                (equal(m.source, a.source) || below(m.source, a.source) ||
                 below(a.source, m.source)))
                return 0;
        }
    }
    if (scratch != 1)
        return 0;
    for (uint32_t i = 0; i < p->masks.n; i++) {
        Mask k = p->masks.ptr[i];
        if (!path_ok(k.target, win) || !k.rights || k.rights > 7)
            return 0;
        int found = 0;
        for (uint32_t j = 0; j < p->mounts.n; j++) {
            Mount m = p->mounts.ptr[j];
            if (covers(m, k.target) && (k.rights & m.rights) == k.rights)
                found = 1;
        }
        if (!found)
            return 0;
        for (uint32_t j = 0; j < i; j++)
            if (equal(k.target, p->masks.ptr[j].target))
                return 0;
    }
    if (!grants(p, r->cwd, READ, 1))
        return 0;
    unsigned mains = 0, scripts = 0;
    for (uint32_t i = 0; i < p->manifest.n; i++) {
        Entry e = p->manifest.ptr[i];
        if (!path_ok(e.path, win) || !hex(e.digest, 64) || e.kind < 1 || e.kind > 5)
            return 0;
        if (e.kind == 1) {
            if (p->profile == RUNTIME && e.evaluation < 2)
                return 0;
            if (!equal(e.path, r->argv.ptr[0]))
                return 0;
            mains++;
        }
        if (e.kind == 5) {
            if (e.evaluation != 4 || p->scripts != 2 || !grants(p, e.path, READ, 0) ||
                grants(p, e.path, WRITE, 0))
                return 0;
            scripts++;
        } else if (!e.evaluation || e.evaluation > p->scripts ||
                   !grants(p, e.path, READ | EXEC, 0) || (e.kind == 2 && p->profile == LEAF))
            return 0;
        for (uint32_t j = 0; j < i; j++) {
            Text a = p->manifest.ptr[j].path;
            if (equal(e.path, a) || below(e.path, a) || below(a, e.path))
                return 0;
        }
    }
    for (uint32_t i = 0; i < p->mounts.n; i++) {
        Mount m = p->mounts.ptr[i];
        if (!(m.rights & EXEC))
            continue;
        int found = 0;
        for (uint32_t j = 0; j < p->manifest.n; j++) {
            Entry e = p->manifest.ptr[j];
            if (e.kind != 5 && covers(m, e.path))
                found = 1;
        }
        if (!found)
            return 0;
    }
    return mains == 1 && ((scripts > 0) == (p->scripts == 2));
}

#define BIT(i) (UINT64_C(1) << (i))
#define BASE (BIT(0) | BIT(1) | BIT(14))
#define FORBIDDEN (BIT(8) | BIT(9) | BIT(10))
static int catalog_ok(const Catalog *c, uint32_t profile, uint64_t required) {
    if (!c || c->platform < LINUX_HOST || c->platform > WINDOWS_HOST || !c->count || !c->offers ||
        c->count > MAX_ITEMS)
        return 0;
    int matched = 0;
    for (uint32_t i = 0; i < c->count; i++) {
        Offer a = c->offers[i];
        if (a.profile > EXTENSION || a.features >= BIT(15) || (a.features & FORBIDDEN))
            return 0;
        if (!a.profile) {
            if (c->platform == WINDOWS_HOST || a.features)
                return 0;
        } else if ((a.features & BASE) != BASE)
            return 0;
        if (a.profile == LEAF &&
            (!(a.features & BIT(11)) || (a.features & (BIT(4) | BIT(5) | BIT(7)))))
            return 0;
        if (a.profile == RUNTIME && ((a.features & (BIT(4) | BIT(5))) != (BIT(4) | BIT(5))))
            return 0;
        for (uint32_t j = 0; j < i; j++)
            if (c->offers[j].profile == a.profile && c->offers[j].features == a.features)
                return 0;
        if (a.profile == profile && (a.features & required) == required)
            matched = 1;
    }
    return matched;
}
static int socket_path(const Policy *p, Ipc a) {
    for (uint32_t i = 0; i < p->mounts.n; i++) {
        Mount m = p->mounts.ptr[i];
        if (!below(m.target, a.path))
            continue;
        if (a.kind == 2 && m.kind != SCRATCH)
            return 0;
        return grants(p, a.path, a.kind == 1 ? READ : WRITE, 1);
    }
    return 0;
}
static int overlaps(Text a, Text b) { return equal(a, b) || below(a, b) || below(b, a); }
static int directory_ok(const Policy *p, Text dir) {
    for (uint32_t i = 0; i < p->manifest.n; i++) {
        Text path = p->manifest.ptr[i].path;
        if (equal(path, dir) || below(path, dir))
            return 0;
    }
    for (uint32_t i = 0; i < p->ipc.n; i++) {
        Text path = p->ipc.ptr[i].path;
        if (path.n && (equal(path, dir) || below(path, dir)))
            return 0;
    }
    return 1;
}
static int channels(const Request *r, int win) {
    const Policy *p = r->policy;
    unsigned count = 0;
    for (uint32_t i = 0; i < p->ipc.n; i++) {
        Ipc a = p->ipc.ptr[i];
        if (a.kind == 3) {
            if (a.path.n || a.target < 3 || ++count > 1)
                return 0;
            int found = 0;
            for (uint32_t j = 0; j < r->maps.n; j++)
                if ((uint32_t)r->maps.ptr[j].target == a.target)
                    found = 1;
            if (!found)
                return 0;
        } else {
            if (win || a.target || !a.kind || a.kind > 2 || !path_ok(a.path, 0) ||
                !socket_path(p, a))
                return 0;
            for (uint32_t j = 0; j < i; j++) {
                Text other = p->ipc.ptr[j].path;
                if (other.n && overlaps(a.path, other))
                    return 0;
            }
            for (uint32_t j = 0; j < p->manifest.n; j++)
                if (overlaps(a.path, p->manifest.ptr[j].path))
                    return 0;
        }
    } /* No other role for confined mapped descriptors is defined. */
    if (!directory_ok(p, r->cwd))
        return 0;
    for (uint32_t i = 0; i < r->env.n; i++) {
        Text v = r->env.ptr[i];
        unsigned offset = !strncmp(v.ptr, "HOME=", 5) ? 5 : !strncmp(v.ptr, "TMPDIR=", 7) ? 7 : 0;
        if (offset) {
            Text dir = {v.ptr + offset, v.n - offset};
            if (!directory_ok(p, dir) || !grants(p, dir, READ, 1))
                return 0;
        }
    }
    return count == r->maps.n && (p->profile != RUNTIME || count == 1);
}
static int validate(const Snapshot *s, int win) {
    const Request *r = &s->request;
    const Policy *p = &s->policy;
    const Binding *b = &s->binding;
    if (!hex(b->owner, 32) || !b->admission || !b->grant || !b->deadline || !b->output ||
        (win ? (!b->staged || b->staged > INT32_MAX) : b->staged != 0))
        return 0;
    if (p->scripts < 1 || p->scripts > 3 || p->lifecycle != 1 || p->network != 1 || p->endpoints.n)
        return 0;
    uint64_t need = BASE;
    if (p->profile == LEAF) {
        if (p->scripts != 1 || r->flags != CONFINED || p->ipc.n || r->maps.n)
            return 0;
        need |= BIT(11);
    }
    if (p->profile == RUNTIME)
        need |= BIT(4) | BIT(5);
    for (uint32_t i = 0; i < p->mounts.n; i++)
        if (!(p->mounts.ptr[i].rights & WRITE))
            need |= BIT(2);
    if (p->masks.n)
        need |= BIT(3);
    if (p->ipc.n)
        need |= BIT(4);
    if (r->maps.n)
        need |= BIT(5);
    if (r->ops.n)
        need |= BIT(6);
    if (r->flags & PTY)
        need |= BIT(7);
    return (p->required & need) == need && access_ok(r, win) && channels(r, win);
}
static Snapshot *snapshot(const Catalog *c, const Request *r, const Binding *b) {
    if (!r || r->size != sizeof *r || (r->flags & ~7u))
        return NULL;
    if (b) {
        if (!(r->flags & CONFINED) || !r->policy || r->policy->size != sizeof(Policy) ||
            !r->policy->profile || !catalog_ok(c, r->policy->profile, r->policy->required))
            return NULL;
    } else if ((r->flags & CONFINED) || r->policy || !catalog_ok(c, 0, 0))
        return NULL;
    Snapshot *s = calloc(1, sizeof *s);
    if (!s)
        return NULL;
    if (!copy_all(s, r, b) || !common(&s->request, c->platform) ||
        (b && !validate(s, c->platform == WINDOWS_HOST))) {
        snapshot_free(s);
        return NULL;
    }
    return s;
}
Snapshot *confined_copy(const Catalog *c, const Request *r, const Binding *b) {
    return b ? snapshot(c, r, b) : NULL;
}
Snapshot *solo_copy(const Catalog *c, const Request *r) { return snapshot(c, r, NULL); }
