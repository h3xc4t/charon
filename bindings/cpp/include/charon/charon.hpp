// C++ interface to charon, over its C API. Needs C++23. Nothing here is compiled into a library, so
// there is no C++ ABI to match.
#ifndef CHARON_CHARON_HPP
#define CHARON_CHARON_HPP

#include <bit>
#include <chrono>
#include <coroutine>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <expected>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>

#include "charon.h"

namespace charon {
inline namespace v1 {

/// Why something failed. `kind` is one of CHARON_ERROR_*, `os_code` that of the system, or 0.
struct [[nodiscard]] Error {
    std::uint32_t kind;
    std::int32_t os_code;

    /// Such as "NotFound".
    [[nodiscard]] std::string_view name() const noexcept { return charon_error_name(kind); }
    [[nodiscard]] friend bool operator==(const Error &, const Error &) = default;
};

template <class T> using Result = std::expected<T, Error>;

/// A file of one engine. It is a number: closing the engine closes the file.
enum class File : std::uint64_t {};
/// An operation that an engine accepted.
enum class Operation : std::uint64_t {};
/// A value of the caller that comes back with the completion.
enum class Tag : std::uint64_t {};

/// How to open a file. Combine them with `|`.
enum class Open : std::uint32_t {
    read = CHARON_OPEN_READ,
    write = CHARON_OPEN_WRITE,
    create = CHARON_OPEN_CREATE,
    truncate = CHARON_OPEN_TRUNCATE,
    exclusive = CHARON_OPEN_EXCLUSIVE,
};
[[nodiscard]] constexpr Open operator|(const Open a, const Open b) noexcept {
    return static_cast<Open>(std::to_underlying(a) | std::to_underlying(b));
}

/// What an operation did although it did not complete.
enum class Effect : std::uint32_t {
    none = CHARON_EFFECT_NONE,
    partial = CHARON_EFFECT_PARTIAL,
    partial_loss = CHARON_EFFECT_PARTIAL_LOSS,
    committed = CHARON_EFFECT_COMMITTED,
    uncertain = CHARON_EFFECT_UNCERTAIN,
};

struct Completed {
    std::uint32_t transferred;
};
struct Canceled {
    Effect effect;
    std::uint32_t transferred;
    std::uint32_t lost;
};
struct Failed {
    Error error;
    Effect effect;
    std::uint32_t transferred;
    std::uint32_t lost;
};
using Outcome = std::variant<Completed, Canceled, Failed>;

/// How an operation ended. It owns the bytes that a read returned.
class [[nodiscard]] Completion {
  public:
    /// Takes over a record from `charon_wait`.
    explicit Completion(const charon_completion &raw) noexcept : raw_{raw} {}
    Completion(Completion &&other) noexcept : raw_{std::exchange(other.raw_, {})} {}
    Completion &operator=(Completion &&other) noexcept {
        std::swap(raw_, other.raw_);
        return *this;
    }
    Completion(const Completion &) = delete;
    Completion &operator=(const Completion &) = delete;
    ~Completion() { charon_completion_free(&raw_); }

    [[nodiscard]] Operation operation() const noexcept { return Operation{raw_.operation}; }
    [[nodiscard]] Tag tag() const noexcept { return Tag{raw_.tag}; }
    /// The result of an offloaded function.
    [[nodiscard]] std::uint64_t value() const noexcept { return raw_.value; }
    /// The bytes that a read returned, valid as long as this object.
    [[nodiscard]] std::span<const std::byte> bytes() const & noexcept {
        return std::as_bytes(std::span{raw_.data, raw_.data_len});
    }
    void bytes() const && = delete;

    [[nodiscard]] Outcome outcome() const noexcept {
        const Effect effect{raw_.effect};
        if (raw_.outcome == CHARON_COMPLETED) {
            return Completed{raw_.transferred};
        }
        if (raw_.outcome == CHARON_CANCELED) {
            return Canceled{effect, raw_.transferred, raw_.lost};
        }
        return Failed{{raw_.error.kind, raw_.error.os_code}, effect, raw_.transferred, raw_.lost};
    }

  private:
    charon_completion raw_;
};

struct Config {
    /// The most operations and the most files. 0 means 256.
    std::uint32_t capacity = 0;
    /// Threads for calls that block. 0 means 4.
    std::uint32_t workers = 0;
    /// Allow offload, whose functions nothing bounds: CHARON_CONFIG_OFFLOAD_MAY_BLOCK.
    bool offload_may_block = false;
};

namespace detail {
[[nodiscard]] inline Result<void> check(const charon_error error) noexcept {
    if (error.kind == CHARON_ERROR_NONE) {
        return {};
    }
    return std::unexpected{Error{error.kind, error.os_code}};
}

/// Nanoseconds: 0 for a negative time, and the largest number below CHARON_FOREVER for one that is
/// too long.
template <class Rep, class Period>
[[nodiscard]] constexpr std::uint64_t
nanoseconds(const std::chrono::duration<Rep, Period> time) noexcept {
    constexpr auto most = std::chrono::nanoseconds::max();
    if (time <= time.zero()) {
        return 0;
    }
    if (std::chrono::duration<double>{time} >= std::chrono::duration<double>{most}) {
        return static_cast<std::uint64_t>(most.count());
    }
    return static_cast<std::uint64_t>(std::chrono::ceil<std::chrono::nanoseconds>(time).count());
}
} // namespace detail

/// An engine on a thread of its own. Any thread may use it, but not while it is moved or destroyed.
///
/// Destroying it cancels what runs, waits for that, and closes its files.
class [[nodiscard]] Engine {
  public:
    [[nodiscard]] static Result<Engine> start(const Config &config = {}) noexcept {
        if (charon_abi_version() != CHARON_ABI_VERSION) {
            return std::unexpected{Error{CHARON_ERROR_UNSUPPORTED, 0}};
        }
        const std::uint32_t flags =
            config.offload_may_block ? std::uint32_t{CHARON_CONFIG_OFFLOAD_MAY_BLOCK} : 0U;
        const charon_config raw{std::uint32_t{sizeof(charon_config)}, config.capacity,
                                config.workers, flags};
        charon_engine *engine = nullptr;
        return detail::check(charon_engine_new(&raw, &engine)).transform([&] {
            return Engine{engine};
        });
    }

    /// Whether this engine can run an operation of charon, such as "Read".
    [[nodiscard]] Result<bool> supports(const std::string_view name) const noexcept {
        std::uint8_t yes = 0;
        return detail::check(charon_engine_supports(raw_.get(), name.data(), name.size(), &yes))
            .transform([&] { return yes != 0; });
    }

    /// Open a file. The path is UTF-8 on Windows and any bytes elsewhere.
    [[nodiscard]] Result<File> open(const std::string_view path, const Open how) const noexcept {
        std::uint64_t file = 0;
        const auto error = charon_file_open(raw_.get(), path.data(), path.size(),
                                            std::to_underlying(how), &file);
        return detail::check(error).transform([&] { return File{file}; });
    }
    /// Close a file. CHARON_ERROR_BUSY means that an operation still uses it.
    [[nodiscard]] Result<void> close(const File file) const noexcept {
        return detail::check(charon_file_close(raw_.get(), std::to_underlying(file)));
    }

    /// Start to read. Without an offset it uses the file's own position, which Windows refuses for
    /// a file that has offsets.
    [[nodiscard]] Result<Operation> read(const File file, const std::optional<std::uint64_t> offset,
                                         const std::size_t length, const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_read(raw_.get(), std::to_underlying(file),
                               offset.value_or(CHARON_CURRENT_POSITION), length,
                               std::to_underlying(tag), operation);
        });
    }
    /// Start to write a copy of `data`.
    [[nodiscard]] Result<Operation> write(const File file,
                                          const std::optional<std::uint64_t> offset,
                                          const std::span<const std::byte> data,
                                          const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            // `unsigned char` may alias any type.
            const auto *const bytes = static_cast<const std::uint8_t *>(
                static_cast<const void *>(data.data()));
            return charon_write(raw_.get(), std::to_underlying(file),
                                offset.value_or(CHARON_CURRENT_POSITION), bytes, data.size(),
                                std::to_underlying(tag), operation);
        });
    }
    /// Start a timer.
    template <class Rep, class Period>
    [[nodiscard]] Result<Operation> sleep(const std::chrono::duration<Rep, Period> time,
                                          const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_sleep(raw_.get(), detail::nanoseconds(time), std::to_underlying(tag),
                                operation);
        });
    }
    /// Call `function(context)` on a worker. `context` must live until the completion, and no
    /// exception may leave `function`. Loop::offload has neither duty.
    [[nodiscard]] Result<Operation> offload(const charon_function function, void *const context,
                                            const Tag tag) const noexcept {
        return submit([&](std::uint64_t *const operation) {
            return charon_offload(raw_.get(), function, context, std::to_underlying(tag),
                                  operation);
        });
    }
    /// Ask to stop an operation. Its completion still comes.
    [[nodiscard]] Result<void> cancel(const Operation operation) const noexcept {
        return detail::check(charon_cancel(raw_.get(), std::to_underlying(operation)));
    }

    /// Take the next completion, however long it takes.
    [[nodiscard]] Result<Completion> wait() const noexcept { return take(CHARON_FOREVER); }
    /// Take the next completion, or fail with CHARON_ERROR_TIMED_OUT after `limit`.
    template <class Rep, class Period>
    [[nodiscard]] Result<Completion>
    wait(const std::chrono::duration<Rep, Period> limit) const noexcept {
        return take(detail::nanoseconds(limit));
    }

    /// Accept nothing more and cancel what runs. `wait` still gives every completion, and then
    /// CHARON_ERROR_CLOSED.
    [[nodiscard]] Result<void> shutdown() const noexcept {
        return detail::check(charon_engine_shutdown(raw_.get()));
    }

  private:
    struct Free {
        void operator()(charon_engine *engine) const noexcept { charon_engine_free(&engine); }
    };
    explicit Engine(charon_engine *const raw) noexcept : raw_{raw} {}

    template <class Start>
    [[nodiscard]] static Result<Operation> submit(const Start &start) noexcept {
        std::uint64_t operation = 0;
        return detail::check(start(&operation)).transform([&] { return Operation{operation}; });
    }
    [[nodiscard]] Result<Completion> take(const std::uint64_t limit) const noexcept {
        charon_completion raw{};
        return detail::check(charon_wait(raw_.get(), limit, &raw)).transform([&] {
            return Completion{raw};
        });
    }

    std::unique_ptr<charon_engine, Free> raw_;
};
static_assert(!std::is_copy_constructible_v<Engine>);
static_assert(std::is_nothrow_move_constructible_v<Engine>);

class Loop;

namespace detail {
/// What an awaited operation and its completion share. The loop's thread alone uses it.
struct State {
    std::coroutine_handle<> waiting;
    std::optional<Completion> completion;
    std::optional<Operation> running;
    std::shared_ptr<void> context;
    const Engine *engine = nullptr;
};

/// An offloaded callable and what came of it.
template <class F> struct Call {
    using Value = std::invoke_result_t<F>;
    F function;
    std::optional<std::expected<Value, std::exception_ptr>> result;

    static std::uint64_t run(void *const context) noexcept {
        auto &call = *static_cast<Call *>(context);
        try {
            if constexpr (std::is_void_v<Value>) {
                std::invoke(std::move(call.function));
                call.result.emplace();
            } else {
                call.result.emplace(std::invoke(std::move(call.function)));
            }
        } catch (...) {
            call.result.emplace(std::unexpect, std::current_exception());
        }
        return 0;
    }
};
} // namespace detail

/// An operation to `co_await`, once and at once, on the thread of its Loop. It starts when awaited
/// and gives a Result<Completion>.
///
/// Destroying the suspended coroutine cancels the operation. The engine keeps the operation's
/// buffers until it has ended.
template <class Start> class [[nodiscard]] Awaitable {
  public:
    Awaitable(const Engine &engine, Start start) : engine_{&engine}, start_{std::move(start)} {}
    Awaitable(Awaitable &&) = delete;
    Awaitable &operator=(Awaitable &&) = delete;
    Awaitable(const Awaitable &) = delete;
    Awaitable &operator=(const Awaitable &) = delete;
    ~Awaitable() {
        if (!state_) {
            return;
        }
        state_->waiting = nullptr;
        if (state_->running && state_->engine != nullptr) {
            // It may have ended, and then there is nothing to cancel.
            static_cast<void>(state_->engine->cancel(*state_->running));
        }
    }

    [[nodiscard]] static bool await_ready() noexcept { return false; }
    [[nodiscard]] bool await_suspend(const std::coroutine_handle<> waiting) {
        state_ = std::make_shared<detail::State>();
        state_->waiting = waiting;
        state_->engine = engine_;
        // The completion's tag owns one reference.
        auto reference = std::make_unique<std::shared_ptr<detail::State>>(state_);
        const Tag tag{std::bit_cast<std::uintptr_t>(reference.get())};
        const Result<Operation> started = start_(*engine_, *state_, tag);
        if (!started) {
            refused_ = started.error();
            return false;
        }
        state_->running = *started;
        static_cast<void>(reference.release());
        return true;
    }
    [[nodiscard]] Result<Completion> await_resume() noexcept {
        if (refused_) {
            return std::unexpected{*refused_};
        }
        return std::move(*state_->completion);
    }

  private:
    const Engine *engine_;
    Start start_;
    std::shared_ptr<detail::State> state_;
    std::optional<Error> refused_;
};

/// Runs coroutines on the thread that calls run_once(). Use it, and destroy the coroutines that
/// wait on it, on that thread only.
///
/// Destroying the loop cancels what runs and waits for that. A coroutine that still waits is never
/// resumed; whoever owns it destroys it.
class [[nodiscard]] Loop {
  public:
    explicit Loop(Engine engine) : engine_{std::make_unique<Engine>(std::move(engine))} {}
    Loop(Loop &&) noexcept = default;
    Loop &operator=(Loop &&) = delete;
    Loop(const Loop &) = delete;
    Loop &operator=(const Loop &) = delete;
    ~Loop() {
        if (!engine_ || !engine_->shutdown()) {
            return;
        }
        // An error ends this too. What the engine then still has is not released.
        while (const Result<Completion> completion = engine_->wait()) {
            const auto state = claim(*completion);
            state->running.reset();
            state->engine = nullptr;
        }
    }

    /// For opening files, and for anything that does not complete through this loop. Do not call
    /// its `wait` and do not submit to it.
    [[nodiscard]] const Engine &engine() const & noexcept { return *engine_; }

    /// Wait for one completion and resume the coroutine that waits for it. False after `limit`.
    template <class Rep, class Period>
    [[nodiscard]] Result<bool> run_once(const std::chrono::duration<Rep, Period> limit) {
        Result<Completion> completion = engine_->wait(limit);
        if (!completion) {
            if (completion.error().kind == CHARON_ERROR_TIMED_OUT) {
                return false;
            }
            return std::unexpected{completion.error()};
        }
        const auto state = claim(*completion);
        state->running.reset();
        state->completion = std::move(*completion);
        if (const auto waiting = std::exchange(state->waiting, nullptr)) {
            waiting.resume();
        }
        return true;
    }

    [[nodiscard]] auto read(const File file, const std::optional<std::uint64_t> offset,
                            const std::size_t length) const {
        return awaitable([=](const Engine &engine, detail::State &, const Tag tag) {
            return engine.read(file, offset, length, tag);
        });
    }
    /// `data` must live until the operation is awaited, which copies it.
    [[nodiscard]] auto write(const File file, const std::optional<std::uint64_t> offset,
                             const std::span<const std::byte> data) const {
        return awaitable([=](const Engine &engine, detail::State &, const Tag tag) {
            return engine.write(file, offset, data, tag);
        });
    }
    template <class Rep, class Period>
    [[nodiscard]] auto sleep(const std::chrono::duration<Rep, Period> time) const {
        return awaitable([=](const Engine &engine, detail::State &, const Tag tag) {
            return engine.sleep(time, tag);
        });
    }

    /// Call `function` on a worker and give its result, or an error if it never ran. An exception
    /// that it throws leaves the `co_await`. It may use only what is safe on another thread and what
    /// lives until it returns, also after its coroutine is destroyed.
    template <class F> [[nodiscard]] auto offload(F function) const {
        using Call = detail::Call<F>;
        auto call = std::make_shared<Call>(std::move(function), std::nullopt);
        auto start = [call](const Engine &engine, detail::State &state, const Tag tag) {
            state.context = call;
            return engine.offload(&Call::run, call.get(), tag);
        };
        return Offload<F, decltype(start)>{*engine_, std::move(start), std::move(call)};
    }

  private:
    template <class F, class Start> class [[nodiscard]] Offload {
      public:
        Offload(const Engine &engine, Start start, std::shared_ptr<detail::Call<F>> call)
            : inner_{engine, std::move(start)}, call_{std::move(call)} {}
        [[nodiscard]] static bool await_ready() noexcept { return false; }
        [[nodiscard]] bool await_suspend(const std::coroutine_handle<> waiting) {
            return inner_.await_suspend(waiting);
        }
        [[nodiscard]] Result<typename detail::Call<F>::Value> await_resume() {
            const Result<Completion> completion = inner_.await_resume();
            if (!completion) {
                return std::unexpected{completion.error()};
            }
            if (!call_->result) {
                return std::unexpected{Error{CHARON_ERROR_CANCELED, 0}};
            }
            auto &result = *call_->result;
            if (!result) {
                std::rethrow_exception(result.error());
            }
            if constexpr (std::is_void_v<typename detail::Call<F>::Value>) {
                return {};
            } else {
                return std::move(*result);
            }
        }

      private:
        Awaitable<Start> inner_;
        std::shared_ptr<detail::Call<F>> call_;
    };

    template <class Start> [[nodiscard]] Awaitable<Start> awaitable(Start start) const {
        return Awaitable<Start>{*engine_, std::move(start)};
    }
    /// The state that a completion's tag owns.
    [[nodiscard]] static std::shared_ptr<detail::State> claim(const Completion &completion) {
        using Reference = std::shared_ptr<detail::State>;
        const auto address = static_cast<std::uintptr_t>(std::to_underlying(completion.tag()));
        const std::unique_ptr<Reference> reference{std::bit_cast<Reference *>(address)};
        return *reference;
    }

    // Its address stays when the loop moves, because operations refer to it.
    std::unique_ptr<Engine> engine_;
};

} // namespace v1
} // namespace charon

#endif
