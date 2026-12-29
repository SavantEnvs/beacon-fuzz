// Leak detection off at build time (fleet policy): ASan and UBSan stay fully active; only LeakSanitizer is
// disabled, via the hook the sanitizer runtime calls. Linked into every fuzz binary by mayhem/build.sh.
extern "C" int __lsan_is_turned_off() { return 1; }
