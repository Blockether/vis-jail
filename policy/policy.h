#ifndef PRIVATE_POLICY_H
#define PRIVATE_POLICY_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const char *ptr;
    uint32_t n;
} Text;
typedef struct {
    int32_t kind, target;
    int64_t value, hard;
} Op;
typedef struct {
    int32_t source, target;
} Map;
typedef struct {
    Text source, target;
    uint32_t kind, rights;
} Mount;
typedef struct {
    Text target;
    uint32_t rights;
} Mask;
typedef struct {
    uint32_t kind;
    Text path;
    uint32_t target;
} Ipc;
typedef struct {
    uint32_t direction, port;
    Text peer;
} Endpoint;
typedef struct {
    Text path;
    uint32_t kind;
    Text digest;
    uint32_t evaluation;
} Entry;
#define VECTOR(T)                                                                                  \
    typedef struct {                                                                               \
        const T *ptr;                                                                              \
        uint32_t n;                                                                                \
    } T##List
VECTOR(Text);
VECTOR(Op);
VECTOR(Map);
VECTOR(Mount);
VECTOR(Mask);
VECTOR(Ipc);
VECTOR(Endpoint);
VECTOR(Entry);
#undef VECTOR
typedef struct {
    uint32_t size, profile, network, lifecycle;
    uint64_t required;
    MountList mounts;
    MaskList masks;
    IpcList ipc;
    EndpointList endpoints;
    EntryList manifest;
    uint32_t scripts;
    Text context;
} Policy;
typedef struct {
    uint32_t size, flags, rows, cols;
    Text cwd;
    TextList argv, env;
    OpList ops;
    MapList maps;
    const Policy *policy;
} Request;
typedef struct {
    Text owner;
    uint64_t admission, grant, deadline, output, staged;
} Binding;
_Static_assert(sizeof(Text) == 16 && _Alignof(Text) == 8, "Text");
_Static_assert(offsetof(Text, ptr) == 0, "Text.ptr");
_Static_assert(offsetof(Text, n) == 8, "Text.n");
_Static_assert(sizeof(Op) == 24 && _Alignof(Op) == 8, "Op");
_Static_assert(offsetof(Op, kind) == 0, "Op.kind");
_Static_assert(offsetof(Op, target) == 4, "Op.target");
_Static_assert(offsetof(Op, value) == 8, "Op.value");
_Static_assert(offsetof(Op, hard) == 16, "Op.hard");
_Static_assert(sizeof(Map) == 8 && _Alignof(Map) == 4, "Map");
_Static_assert(offsetof(Map, source) == 0, "Map.source");
_Static_assert(offsetof(Map, target) == 4, "Map.target");
_Static_assert(sizeof(Mount) == 40 && _Alignof(Mount) == 8, "Mount");
_Static_assert(offsetof(Mount, source) == 0, "Mount.source");
_Static_assert(offsetof(Mount, target) == 16, "Mount.target");
_Static_assert(offsetof(Mount, kind) == 32, "Mount.kind");
_Static_assert(offsetof(Mount, rights) == 36, "Mount.rights");
_Static_assert(sizeof(Mask) == 24 && _Alignof(Mask) == 8, "Mask");
_Static_assert(offsetof(Mask, target) == 0, "Mask.target");
_Static_assert(offsetof(Mask, rights) == 16, "Mask.rights");
_Static_assert(sizeof(Ipc) == 32 && _Alignof(Ipc) == 8, "Ipc");
_Static_assert(offsetof(Ipc, kind) == 0, "Ipc.kind");
_Static_assert(offsetof(Ipc, path) == 8, "Ipc.path");
_Static_assert(offsetof(Ipc, target) == 24, "Ipc.target");
_Static_assert(sizeof(Endpoint) == 24 && _Alignof(Endpoint) == 8, "Endpoint");
_Static_assert(offsetof(Endpoint, direction) == 0, "Endpoint.direction");
_Static_assert(offsetof(Endpoint, port) == 4, "Endpoint.port");
_Static_assert(offsetof(Endpoint, peer) == 8, "Endpoint.peer");
_Static_assert(sizeof(Entry) == 48 && _Alignof(Entry) == 8, "Entry");
_Static_assert(offsetof(Entry, path) == 0, "Entry.path");
_Static_assert(offsetof(Entry, kind) == 16, "Entry.kind");
_Static_assert(offsetof(Entry, digest) == 24, "Entry.digest");
_Static_assert(offsetof(Entry, evaluation) == 40, "Entry.evaluation");
_Static_assert(sizeof(Request) == 104 && _Alignof(Request) == 8, "Request");
_Static_assert(offsetof(Request, size) == 0, "Request.size");
_Static_assert(offsetof(Request, flags) == 4, "Request.flags");
_Static_assert(offsetof(Request, rows) == 8, "Request.rows");
_Static_assert(offsetof(Request, cols) == 12, "Request.cols");
_Static_assert(offsetof(Request, cwd) == 16, "Request.cwd");
_Static_assert(offsetof(Request, argv) == 32, "Request.argv");
_Static_assert(offsetof(Request, env) == 48, "Request.env");
_Static_assert(offsetof(Request, ops) == 64, "Request.ops");
_Static_assert(offsetof(Request, maps) == 80, "Request.maps");
_Static_assert(offsetof(Request, policy) == 96, "Request.policy");
_Static_assert(sizeof(Policy) == 128 && _Alignof(Policy) == 8, "Policy");
_Static_assert(offsetof(Policy, size) == 0, "Policy.size");
_Static_assert(offsetof(Policy, profile) == 4, "Policy.profile");
_Static_assert(offsetof(Policy, network) == 8, "Policy.network");
_Static_assert(offsetof(Policy, lifecycle) == 12, "Policy.lifecycle");
_Static_assert(offsetof(Policy, required) == 16, "Policy.required");
_Static_assert(offsetof(Policy, mounts) == 24, "Policy.mounts");
_Static_assert(offsetof(Policy, masks) == 40, "Policy.masks");
_Static_assert(offsetof(Policy, ipc) == 56, "Policy.ipc");
_Static_assert(offsetof(Policy, endpoints) == 72, "Policy.endpoints");
_Static_assert(offsetof(Policy, manifest) == 88, "Policy.manifest");
_Static_assert(offsetof(Policy, scripts) == 104, "Policy.scripts");
_Static_assert(offsetof(Policy, context) == 112, "Policy.context");
_Static_assert(sizeof(Binding) == 56 && _Alignof(Binding) == 8, "Binding");
_Static_assert(offsetof(Binding, owner) == 0, "Binding.owner");
_Static_assert(offsetof(Binding, admission) == 16, "Binding.admission");
_Static_assert(offsetof(Binding, grant) == 24, "Binding.grant");
_Static_assert(offsetof(Binding, deadline) == 32, "Binding.deadline");
_Static_assert(offsetof(Binding, output) == 40, "Binding.output");
_Static_assert(offsetof(Binding, staged) == 48, "Binding.staged");
enum Platform { LINUX_HOST = 1, DARWIN_HOST, WINDOWS_HOST };
typedef struct {
    uint32_t profile;
    uint64_t features;
} Offer;
/* Private, typed provider data, never caller-supplied capabilities. */
typedef struct {
    enum Platform platform;
    const Offer *offers;
    uint32_t count;
} Catalog;
typedef struct Snapshot Snapshot;
Snapshot *confined_copy(const Catalog *, const Request *, const Binding *);
Snapshot *solo_copy(const Catalog *, const Request *);
const Request *snapshot_request(const Snapshot *);
const Binding *snapshot_binding(const Snapshot *);
const Entry *snapshot_executable(const Snapshot *, Text);
void snapshot_free(Snapshot *);
#endif
