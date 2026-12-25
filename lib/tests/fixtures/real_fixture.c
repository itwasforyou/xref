typedef struct Record {
    int id;
    int value;
    long long total;
    unsigned short flags;
} Record;

typedef int (*Fn)(int, int);

__attribute__((noinline)) int score_a(Record *r) {
    return r->value + (int)r->flags;
}

__attribute__((noinline)) int score_b(Record *r) {
    return r->value * (int)r->flags;
}

__attribute__((noinline)) int fallthrough_switch(int x) {
    int r = 0;
    switch (x) {
    case 0:
        r += 1;
    case 1:
        r += 2;
        break;
    case 2:
        r += 4;
    case 3:
        r += 8;
        break;
    default:
        r = 9;
        break;
    }
    return r;
}

__attribute__((noinline)) int shared_labels(int x) {
    switch (x) {
    case 0:
    case 1:
        return 7;
    case 2:
        return 9;
    default:
        return 0;
    }
}

__attribute__((noinline)) int loop_sum(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        for (int j = 0; j < n; j++) {
            s += i + j;
        }
    }
    return s;
}

__attribute__((noinline)) int add_pair(int a, int b) {
    return a + b;
}

__attribute__((noinline)) int apply(Fn f, int a, int b) {
    return f(a, b);
}

__attribute__((noinline)) int entry_point(void) {
    Record r = {1, 4, 12, 3};
    return fallthrough_switch(2) + shared_labels(1) + loop_sum(3) + score_a(&r) + score_b(&r) + apply(add_pair, 1, 2);
}

#ifdef BUILD_DLL
int DllMain(void *module, unsigned int reason, void *reserved) {
    (void)module;
    (void)reason;
    (void)reserved;
    return 1;
}
#endif
