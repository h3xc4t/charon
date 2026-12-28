# C++ quickstart

Needs a C++23 compiler with `std::expected`, and CMake 3.25 or later.
The C package has the C++ header too. In an empty directory, unpack the one for
your system from the [release](https://github.com/h3xc4t/charon/releases):

```sh
SYSTEM=linux-x64   # or another of the release, such as linux-musl-arm64 or darwin-arm64
mkdir charon
curl -fsSL https://github.com/h3xc4t/charon/releases/download/v0.1.0/charon-c-0.1.0-$SYSTEM.tar.gz |
  tar xz -C charon --strip-components 1
```

Put this in `CMakeLists.txt`:

```cmake
cmake_minimum_required(VERSION 3.25)
project(hello LANGUAGES CXX)
add_subdirectory(charon/cpp)
add_executable(hello hello.cpp)
target_link_libraries(hello PRIVATE charon::charon)
```

And this in `hello.cpp`:

```cpp
#include <charon/charon.hpp>

#include <chrono>
#include <coroutine>
#include <cstdio>
#include <exception>
#include <span>
#include <string_view>
#include <utility>

using namespace std::chrono_literals;

// The header brings no coroutine type. This is the smallest one: it starts at once, and
// destroying it cancels what it waits for.
struct Task {
    struct promise_type {
        Task get_return_object() {
            return Task{std::coroutine_handle<promise_type>::from_promise(*this)};
        }
        std::suspend_never initial_suspend() noexcept { return {}; }
        std::suspend_always final_suspend() noexcept { return {}; }
        void return_void() noexcept {}
        void unhandled_exception() noexcept { std::terminate(); }
    };
    explicit Task(std::coroutine_handle<promise_type> handle) : handle{handle} {}
    Task(const Task &) = delete;
    Task &operator=(const Task &) = delete;
    ~Task() { handle.destroy(); }
    std::coroutine_handle<promise_type> handle;
};

Task hello(const charon::Loop &loop, const charon::Engine &engine) {
    using charon::Open;
    // Failures are std::expected. value() throws, and this program ends then.
    const auto file =
        engine.open("notes.txt", Open::read | Open::write | Open::create | Open::truncate).value();
    constexpr std::string_view text = "hello from charon\n";
    const auto written = co_await loop.write(file, 0, std::as_bytes(std::span{text}));
    written.value();
    const auto read = co_await loop.read(file, 0, 64);
    const auto bytes = read.value().bytes();
    std::fwrite(bytes.data(), 1, bytes.size(), stdout);
    engine.close(file).value();
}

Task nap(const charon::Loop &loop) {
    static_cast<void>(co_await loop.sleep(60s));
    std::puts("unexpected: slept for a minute");
}

int main() {
    charon::Loop loop{charon::Engine::start().value()};
    {
        const Task task = hello(loop, loop.engine());
        while (!task.handle.done()) static_cast<void>(loop.run_once(1s).value());
    }
    {
        const Task task = nap(loop);
        static_cast<void>(loop.run_once(100ms).value());
        if (!task.handle.done()) std::puts("canceled after 100 ms");
    }
}
```

```sh
cmake -B build && cmake --build build
./build/hello
```

Next: the [C++ interface](../../bindings/cpp/README.md) and
[`charon.hpp`](../../bindings/cpp/include/charon/charon.hpp), which documents
each function.
