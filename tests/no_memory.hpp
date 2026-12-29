#pragma once

// Memory that runs out once, at a place of the test's choice, in whatever thread. For one source file of a program.

#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <new>

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wmismatched-new-delete" // where it sees only one of the two
#endif

// ─── The allocation that fails ───────────────────────────────────────────────

namespace {
constinit std::atomic<long> g_made{0};       // since arm()
constinit std::atomic<long> g_fails{-1};     // which of them; -1: none
constinit std::atomic<bool> g_is_armed{false};

void *take(std::size_t n, std::size_t alignment) noexcept {
  if (g_is_armed.load(std::memory_order_relaxed) && g_made.fetch_add(1, std::memory_order_relaxed) == g_fails.load(std::memory_order_relaxed)) return nullptr;
  if (n == 0) n = 1;
  return alignment <= alignof(std::max_align_t) ? std::malloc(n) : std::aligned_alloc(alignment, (n + alignment - 1) / alignment * alignment);
}
void *take_or_throw(std::size_t n, std::size_t alignment) {
  if (void *p = take(n, alignment)) return p;
  throw std::bad_alloc();
}
void arm(long which) {
  g_made = 0;
  g_fails = which;
  g_is_armed = true;
}
} // namespace

// NOLINTBEGIN(misc-new-delete-overloads)
void *operator new(std::size_t n) { return take_or_throw(n, 0); }
void *operator new[](std::size_t n) { return take_or_throw(n, 0); }
void *operator new(std::size_t n, std::align_val_t a) { return take_or_throw(n, static_cast<std::size_t>(a)); }
void *operator new[](std::size_t n, std::align_val_t a) { return take_or_throw(n, static_cast<std::size_t>(a)); }
void *operator new(std::size_t n, const std::nothrow_t & /*t*/) noexcept { return take(n, 0); }
void *operator new[](std::size_t n, const std::nothrow_t & /*t*/) noexcept { return take(n, 0); }
void *operator new(std::size_t n, std::align_val_t a, const std::nothrow_t & /*t*/) noexcept { return take(n, static_cast<std::size_t>(a)); }
void *operator new[](std::size_t n, std::align_val_t a, const std::nothrow_t & /*t*/) noexcept { return take(n, static_cast<std::size_t>(a)); }
void operator delete(void *p) noexcept { std::free(p); }
void operator delete[](void *p) noexcept { std::free(p); }
void operator delete(void *p, std::size_t /*n*/) noexcept { std::free(p); }
void operator delete[](void *p, std::size_t /*n*/) noexcept { std::free(p); }
void operator delete(void *p, std::align_val_t /*a*/) noexcept { std::free(p); }
void operator delete[](void *p, std::align_val_t /*a*/) noexcept { std::free(p); }
void operator delete(void *p, std::size_t /*n*/, std::align_val_t /*a*/) noexcept { std::free(p); }
void operator delete[](void *p, std::size_t /*n*/, std::align_val_t /*a*/) noexcept { std::free(p); }
// NOLINTEND(misc-new-delete-overloads)
