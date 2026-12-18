#define main ring_nano_main
#include "main.c"
#undef main

int main(int argc, char **argv) {
    u8 seed[32], zero[32] = {0};
    if (argc != 2) return 2;
    memset(seed, 0xff, sizeof(seed));
    if (load_seed(argv[1], seed) != -1) return 1;
    return memcmp(seed, zero, sizeof(seed)) != 0;
}
