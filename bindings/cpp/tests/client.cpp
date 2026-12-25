// Uses the C++ interface. Returns 0 on success. Its argument is a path it may create a file at.
#include "charon/charon.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>

namespace {

using namespace std::chrono_literals;

void require(const bool condition, const int line) {
    if (!condition) {
        static_cast<void>(std::fprintf(stderr, "client.cpp:%d failed\n", line));
        std::exit(1);
    }
}
#define CHECK(...) require(static_cast<bool>(__VA_ARGS__), __LINE__)

/// The smallest coroutine that starts at once and is destroyed by its owner.
class [[nodiscard]] Task {
  public:
    struct promise_type {
        Task get_return_object() {
            return Task{std::coroutine_handle<promise_type>::from_promise(*this)};
        }
        static std::suspend_never initial_suspend() noexcept { return {}; }
        static std::suspend_always final_suspend() noexcept { return {}; }
        static void return_void() noexcept {}
        [[noreturn]] static void unhandled_exception() noexcept { std::terminate(); }
    };
    explicit Task(const std::coroutine_handle<promise_type> handle) noexcept : handle_{handle} {}
    Task(Task &&) = delete;
    Task &operator=(Task &&) = delete;
    Task(const Task &) = delete;
    Task &operator=(const Task &) = delete;
    ~Task() { handle_.destroy(); }
    [[nodiscard]] bool done() const noexcept { return handle_.done(); }

  private:
    std::coroutine_handle<promise_type> handle_;
};

charon::Loop make_loop() {
    return charon::Loop{charon::Engine::start({.offload_may_block = true}).value()};
}

void finish(charon::Loop &loop, const Task &task) {
    while (!task.done()) {
        CHECK(loop.run_once(20s).value());
    }
}

Task files(const charon::Loop &loop, const std::string path) {
    using charon::Open;
    const auto how = Open::read | Open::write | Open::create | Open::truncate;
    const charon::File file = loop.engine().open(path, how).value();
    const std::string text = "carried across";
    const auto written = co_await loop.write(file, 0, std::as_bytes(std::span{text}));
    CHECK(std::get<charon::Completed>(written.value().outcome()).transferred == text.size());
    const auto read = co_await loop.read(file, 8, 100);
    const auto bytes = read.value().bytes();
    CHECK(bytes.size() == 6 && std::memcmp(bytes.data(), "across", 6) == 0);
    CHECK(loop.engine().close(file));
    const auto refused = co_await loop.read(file, 0, 1);
    CHECK(!refused && refused.error().name() == "BadDescriptor");
    CHECK(std::remove(path.c_str()) == 0);
    const auto missing = loop.engine().open(path, Open::read);
    CHECK(!missing && missing.error().kind == CHARON_ERROR_NOT_FOUND);
}

Task offloads(const charon::Loop &loop) {
    const auto text = co_await loop.offload([] { return std::string(100, 'x'); });
    CHECK(text.value().size() == 100);
    const auto nothing = co_await loop.offload([] {});
    CHECK(nothing.has_value());
    bool caught = false;
    try {
        static_cast<void>(co_await loop.offload([]() -> int { throw std::runtime_error{"no"}; }));
    } catch (const std::runtime_error &) {
        caught = true;
    }
    CHECK(caught);
}

Task sleep_long(const charon::Loop &loop, bool &resumed) {
    static_cast<void>(co_await loop.sleep(std::chrono::hours{1'000'000'000}));
    resumed = true;
}

void blocking() {
    auto engine = charon::Engine::start({.capacity = 1}).value();
    CHECK(engine.supports("Read").value());
    CHECK(engine.offload(nullptr, nullptr, charon::Tag{0}).error().kind ==
          CHARON_ERROR_INVALID_INPUT);
    const auto operation = engine.sleep(1h, charon::Tag{7}).value();
    CHECK(engine.sleep(1h, charon::Tag{8}).error().kind == CHARON_ERROR_BUSY);
    CHECK(engine.wait(1ms).error().kind == CHARON_ERROR_TIMED_OUT);
    const charon::Engine moved = std::move(engine);
    CHECK(moved.cancel(operation));
    const auto done = moved.wait().value();
    CHECK(done.tag() == charon::Tag{7} && done.operation() == operation);
    CHECK(std::holds_alternative<charon::Canceled>(done.outcome()));
}

} // namespace

int main(const int count, char *const *const arguments) {
    CHECK(count == 2);
    blocking();
    auto loop = make_loop();
    {
        const Task task = files(loop, arguments[1]);
        finish(loop, task);
        const Task work = offloads(loop);
        finish(loop, work);
    }
    bool resumed = false;
    {
        // Destroying a suspended coroutine cancels its operation. The completion resumes nothing.
        const Task task = sleep_long(loop, resumed);
        CHECK(!loop.run_once(1ms).value());
    }
    CHECK(loop.run_once(20s).value());
    CHECK(!resumed);
    {
        // A loop may go before a coroutine that waits on it.
        std::optional<charon::Loop> brief{make_loop()};
        const Task task = sleep_long(*brief, resumed);
        brief.reset();
        CHECK(!task.done());
    }
    CHECK(!resumed);
    return 0;
}
