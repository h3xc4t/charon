# C++ guidelines

Write C++23. Public headers must compile as C++17, the most used standard. Take C++26 features one by one, behind their feature-test macros. Read this with the [shared rules](README.md).

## 1. Enforcement

| Level | Use |
|---|---|
| Types | Move-only classes, `&&`-qualified transitions, `std::variant`, concepts |
| Compile-time evaluation | `static_assert`, `constexpr`, `consteval`, `constinit` |
| Lint | GCC and Clang warnings as errors, clang-tidy |
| Proof | CBMC for C-like code |
| Test | Unit tests under ASan, UBSan and TSan |
| Debug assertion | `assert`, hardened standard library |
| Runtime error | `std::expected`, or an exception type |

A move leaves a usable object behind, so the compiler does not stop use after a move. `bugprone-use-after-move` in clang-tidy does. GCC 16 accepted the same code without a warning.

## 2. Project baseline

Build with GCC and with Clang. GCC:

```text
-std=c++23 -Werror -O2 -D_GLIBCXX_ASSERTIONS
-Wall -Wextra -Wpedantic -Walloc-size -Walloc-zero -Walloca -Warith-conversion
-Warray-bounds=2 -Warray-parameter=2 -Wattribute-alias=2 -Wbidi-chars=ucn
-Wcalloc-transposed-args -Wcast-align=strict -Wcast-qual -Wconversion
-Wdangling-pointer=2 -Wdate-time -Wdouble-promotion -Wduplicated-branches
-Wduplicated-cond -Wflex-array-member-not-at-end -Wfloat-equal -Winvalid-utf8
-Wformat-overflow=2 -Wformat-signedness -Wformat-truncation=2 -Wformat=2
-Wimplicit-fallthrough=5 -Wlogical-op -Wmissing-declarations -Wmultichar
-Wnull-dereference -Wnormalized=nfc -Wpacked -Wpadded -Wpointer-arith -Wredundant-decls
-Wshadow -Wshift-negative-value -Wshift-overflow=2 -Wstrict-aliasing=3 -Wstring-compare
-Wswitch-default -Wswitch-enum -Wtrampolines -Wundef -Wuninitialized
-Wunused-const-variable=2 -Wunused-macros -Wuse-after-free=3 -Wvla-larger-than=0
-Wvector-operation-performance -Wwrite-strings -Wxor-used-as-pow -Wzero-length-bounds
-Wsign-conversion -Waligned-new=all -Wcomma-subscript -Wconditionally-supported
-Wctor-dtor-privacy -Wdeprecated-copy-dtor -Wdeprecated-enum-enum-conversion
-Wdeprecated-enum-float-conversion -Wextra-semi -Winvalid-imported-macros
-Wmismatched-tags -Wnon-virtual-dtor -Wold-style-cast -Woverloaded-virtual
-Wplacement-new=2 -Wredundant-move -Wredundant-tags -Wsign-promo -Wstrict-null-sentinel
-Wsuggest-final-methods -Wsuggest-final-types -Wsuggest-override -Wuseless-cast
-Wvirtual-inheritance -Wvolatile -Wvla -Wzero-as-null-pointer-constant
```

`-Wmultiple-inheritance` is missing on purpose: the visitor in section 3 inherits from several lambdas. Clang:

```text
-std=c++23 -Werror -Weverything -Wno-c++98-compat -Wno-c++98-compat-pedantic
-Wno-pre-c++20-compat-pedantic -Wno-unsafe-buffer-usage -Wno-padded
-Wno-poison-system-directories -Wno-shadow-uncaptured-local
```

In clang-tidy enable `bugprone-*`, `clang-analyzer-*`, `cppcoreguidelines-*` and `performance-*`, and make `bugprone-use-after-move` an error. A `NOLINT` names its check and its reason.

## 3. Types and state

```cpp
#include <cstdint>
#include <memory>
#include <type_traits>
#include <utility>
#include <variant>

struct Completed { std::uint32_t bytes; };
struct Cancelled { std::uint32_t partial; };
struct Failed { std::int32_t raw_os_error; };
using Outcome = std::variant<Completed, Cancelled, Failed>;

template <class... Ts> struct Match : Ts... { using Ts::operator()...; };
template <class... Ts> Match(Ts...) -> Match<Ts...>;

[[nodiscard]] constexpr std::uint32_t transferred(const Outcome &outcome) {
    return std::visit(Match{
        [](const Completed &c) { return c.bytes; },
        [](const Cancelled &c) { return c.partial; },
        [](const Failed &) { return std::uint32_t{0}; },
    }, outcome);
}
static_assert(transferred(Completed{512}) == 512);

class [[nodiscard]] Draining {
  public:
    [[nodiscard]] bool finished() const noexcept { return true; }
};

class [[nodiscard]] Engine {
  public:
    explicit Engine(int raw) noexcept : raw_{raw} {}
    Engine(Engine &&other) noexcept : raw_{std::exchange(other.raw_, -1)} {}
    Engine &operator=(Engine &&) = delete;
    Engine(const Engine &) = delete;
    Engine &operator=(const Engine &) = delete;
    ~Engine() { /* leak or drain if raw_ is still owned */ }

    [[nodiscard]] Draining close() && noexcept { raw_ = -1; return {}; }

  private:
    int raw_;
};
static_assert(!std::is_copy_constructible_v<Engine>);
static_assert(std::is_nothrow_move_constructible_v<Engine>);

int main() {
    Engine engine{3};
    const Draining draining = std::move(engine).close();
    return draining.finished() ? 0 : 1;
}
```

- Use a class with an `explicit` constructor for each unit.
- `close() &&` can only be called on an expiring object, so the caller writes `std::move` and sees the hand-over.
- `std::visit` with a set of lambdas fails to compile when a case is missing. Do not add a generic `auto` case.
- Mark every local and member function `const` unless it changes something. Use `enum class` with a fixed underlying type.
- Delete copying on every owner. Make moves `noexcept`.

## 4. Compile-time evaluation

Use `static_assert` for layouts, tables and type properties. Mark functions `consteval` when they must never run later. Use `constinit` for globals.

## 5. Failures

Return `std::expected` for failures that callers handle. Offer exceptions only as a thin layer on top. Mark functions `noexcept` only when they cannot throw: a throw through `noexcept` ends the program. A destructor never throws.

## 6. Control flow

Release through destructors, not cleanup paths. Return early. Keep lambdas that capture by reference inside the scope they refer to.

## 7. Arithmetic

Brace initialization rejects narrowing. Use `std::in_range` before a cast and `std::cmp_less` for mixed signs. Check external sums with `__builtin_add_overflow` on GCC and Clang, or by comparing with the limit first.

## 8. Allocation and ownership

Use `std::unique_ptr` with a deleter for foreign handles, `std::span` and `std::string_view` for borrows. Never return a view of a temporary. Use `std::shared_ptr` only when lifetime is truly shared. Containers report exhaustion by throwing: catch `std::bad_alloc` before the ABI.

## 9. Data layout and dispatch

Prefer `std::variant` and constant tables to virtual functions for closed sets. Make table sizes `constexpr` and assert them.

## 10. Concurrency

Use `std::jthread` and `std::stop_token`. Lock with `std::scoped_lock`. Write the memory order on every atomic. A coroutine's parameters by reference may not outlive its first suspension: take owners by value. Destroying a suspended coroutine must leave in-flight buffers with the engine.

## 11. Wire formats

Use `std::bit_cast` or `std::memcpy`, never `reinterpret_cast` to a record. Assert `std::is_trivially_copyable_v`, the size and the offsets. Convert with `std::byteswap` when `std::endian::native` differs.

## 12. Unsafe boundaries

Allow `reinterpret_cast`, `const_cast` and raw `new` in one internal directory only. Catch everything, with `catch (...)`, in each function that C can call.

## 13. Dependencies

The binding needs the standard library and the C header.

## 14. Public APIs

Mark classes that own something `[[nodiscard]]`, as well as results. Keep the binding header-only over the C ABI, so that no C++ ABI is published. Use an inline namespace for the version.

## 15. Verification

Run the header through C++17, 20, 23 and 26 on GCC and Clang, and through MSVC on Windows. Run tests under ASan with UBSan, and separately under TSan.

## 16. Numerical contracts

Use `std::chrono::duration` for time and one class per other unit.

## 17. Numerical libraries

None is needed.

## 18. Traits

Default `operator==` and `<=>` where their laws hold. Pin properties with `static_assert`, for example `!std::is_copy_constructible_v<Engine>`. Constrain templates with concepts.

## C++26

Contracts (`pre`, `post`, `contract_assert`) are runtime checks here, not proof. With GCC 16.2 they need `-lstdc++exp`, and a violated precondition inside a `static_assert` was accepted. `= delete("reason")` explains a forbidden copy.

## Older versions

| C++23 or 20 | C++17 |
|---|---|
| `std::expected` | A small result class over `std::variant` |
| Concepts | `static_assert` in the body, or `std::enable_if_t` |
| `std::span` | Pointer and length |
| `std::bit_cast` | `std::memcpy` |
| `std::jthread` | `std::thread` joined in a destructor |
| `consteval`, `constinit` | `constexpr` and `static_assert` |
