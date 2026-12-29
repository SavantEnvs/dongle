// Leak detection off by default for every ASan target (build-time; ASan stays on).
extern "C" int __lsan_is_turned_off() { return 1; }
