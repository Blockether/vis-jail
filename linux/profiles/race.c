#include <assert.h>
#include <pthread.h>
#include "fixture.h"
static void reject(struct profile p, struct binding b) {
    struct ticket a = {b, p, false};
    assert(!claim(&a, b, p));
}
static void shapes(void) {
    struct binding b = identity(0);
    for (unsigned i = 0; i < IMAGE_COUNT; i++) {
        struct profile p = fixture(i);
        struct ticket a = {b, p, false};
        assert(claim(&a, b, p));
        assert(!claim(&a, b, p));
        for (unsigned bit = 0; bit < 32; bit++) {
            struct profile q = p;
            q.rights ^= 1u << bit;
            reject(q, b);
        }
        struct profile q = p;
        q.target++;
        reject(q, b);
        q = p;
        q.rows++;
        reject(q, b);
        q = p;
        q.cols++;
        reject(q, b);
        q = p;
        q.role++;
        reject(q, b);
        for (unsigned j = 0; j < IMAGE_COUNT; j++)
            if (i != j) {
                struct ticket t = {b, p, false};
                assert(!claim(&t, b, fixture(j)));
                assert(!claim(&t, b, p));
            }
        for (int n = 0; n < 5; n++) {
            struct binding z = b;
            uint64_t *field[] = {&z.owner, &z.project, &z.session, &z.admission, &z.grant};
            *field[n] = 0;
            reject(p, z);
        }
    }
    reject(fixture(IMAGE_COUNT), b);
}
enum { THREADS = 8, ROUNDS = 300 };
static pthread_barrier_t start, end;
static struct ticket t;
static int passed[THREADS];
static void sync_now(pthread_barrier_t *b) {
    int rc = pthread_barrier_wait(b);
    assert(rc == 0 || rc == PTHREAD_BARRIER_SERIAL_THREAD);
}
static void *run(void *arg) {
    int i = *(int *)arg;
    for (int n = 0; n < ROUNDS; n++) {
        sync_now(&start);
        int valid = n % 3 == 0 || (n % 3 == 1 && i == 0);
        passed[i] = claim(&t, identity(valid ? 0 : 1), fixture(NATIVE));
        assert(!passed[i] || valid);
        sync_now(&end);
    }
    return NULL;
}
int main(void) {
    shapes();
    pthread_t workers[THREADS];
    int ids[THREADS];
    assert(!pthread_barrier_init(&start, NULL, THREADS + 1));
    assert(!pthread_barrier_init(&end, NULL, THREADS + 1));
    t.binding = identity(0);
    t.approved = fixture(NATIVE);
    for (int i = 0; i < THREADS; i++) {
        ids[i] = i;
        assert(!pthread_create(&workers[i], NULL, run, &ids[i]));
    }
    for (int n = 0; n < ROUNDS; n++) {
        atomic_store(&t.spent, false);
        sync_now(&start);
        sync_now(&end);
        int count = 0;
        for (int i = 0; i < THREADS; i++)
            count += passed[i];
        assert(count <= 1 && (n % 3 != 0 || count == 1) && (n % 3 != 2 || count == 0));
        assert(!claim(&t, identity(0), fixture(NATIVE)));
    }
    for (int i = 0; i < THREADS; i++)
        assert(!pthread_join(workers[i], NULL));
    return 0;
}