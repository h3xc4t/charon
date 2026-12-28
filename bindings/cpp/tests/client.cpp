// Uses the C++ interface. Returns 0 on success. Its argument is a path it may create a file at.
#include "charon/charon.hpp"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <thread>

namespace {

using namespace std::chrono_literals;

[[noreturn]] void fail(const int line) {
    static_cast<void>(std::fprintf(stderr, "client.cpp:%d failed\n", line));
    std::exit(1);
}
#define CHECK(...) ((__VA_ARGS__) ? static_cast<void>(0) : fail(__LINE__))

/// The smallest coroutine that starts at once and is destroyed by its owner.
class [[nodiscard]] Task {
  public:
    struct promise_type {
        Task get_return_object() {
            return Task{std::coroutine_handle<promise_type>::from_promise(*this)};
        }
        static std::suspend_never initial_suspend() noexcept {
            return {};
        }
        static std::suspend_always final_suspend() noexcept {
            return {};
        }
        static void return_void() noexcept {}
        [[noreturn]] static void unhandled_exception() noexcept {
            std::terminate();
        }
    };
    explicit Task(const std::coroutine_handle<promise_type> handle) noexcept : handle_{handle} {}
    Task(Task &&) = delete;
    Task &operator=(Task &&) = delete;
    Task(const Task &) = delete;
    Task &operator=(const Task &) = delete;
    ~Task() {
        handle_.destroy();
    }
    [[nodiscard]] bool done() const noexcept {
        return handle_.done();
    }

  private:
    std::coroutine_handle<promise_type> handle_;
};

charon::Loop make_loop() {
    const charon::Config config{
        .quirks = charon::Quirk::offload_may_block | charon::Quirk::dns_may_block |
                  charon::Quirk::signal_wait_may_block | charon::Quirk::copy_zero_copy_send |
                  charon::Quirk::recv_handles_late_cloexec |
                  charon::Quirk::unix_path_connect_may_block |
                  charon::Quirk::open_may_modify_at_fd_limit | charon::Quirk::lazy_commit |
                  charon::Quirk::decommit_may_lose_granules | charon::Quirk::map_may_lose_granules,
        .stream_buffers = 8,
        .stream_buffer_size = 1024};
    return charon::Loop{charon::Engine::start(config).value()};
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

bool completed(const charon::Result<charon::Completion> &result) {
    return result && std::holds_alternative<charon::Completed>(result->outcome());
}
/// The kind of a refusal or a failure, or CHARON_ERROR_NONE.
std::uint32_t failure(const charon::Result<charon::Completion> &result) {
    if (!result) {
        return result.error().kind;
    }
    const auto outcome = result->outcome();
    const auto *const failed = std::get_if<charon::Failed>(&outcome);
    return failed == nullptr ? std::uint32_t{CHARON_ERROR_NONE} : failed->error.kind;
}
/// Not every system and file system has each operation.
bool optional(const charon::Result<charon::Completion> &result) {
    CHECK(completed(result) || failure(result) == CHARON_ERROR_UNSUPPORTED);
    return completed(result);
}

Task memory(const charon::Loop &loop, const std::string path) {
    using charon::Backing, charon::Granule, charon::Granules, charon::Open;
    constexpr std::size_t length = 65536;
    const auto &engine = loop.engine();
    CHECK(engine.reserve(3, 1, Backing::memory).error().kind == CHARON_ERROR_INVALID_INPUT);
    const auto space = engine.reserve(length, 2, Backing::memory).value();
    const Granules both{.reservation = space, .count = 2};
    const Granule one{space, 0};
    const Granule two{space, 1};
    const std::string text = "memory";
    const auto data = std::as_bytes(std::span{text});
    const auto write = [&] {
        return loop.run([=](auto &e, auto tag) { return e.write_memory(one, data, tag); });
    };
    const auto holds = [&](const charon::Result<charon::Completion> &read) {
        return completed(read) && std::ranges::equal(read->bytes(), data);
    };
    const auto moved = [&](const charon::Result<charon::Completion> &move) {
        return std::get<charon::Completed>(move.value().outcome()).transferred == text.size();
    };
    CHECK(failure(co_await write()) == CHARON_ERROR_INVALID_INPUT);
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) { return e.commit(both, tag); })));
    CHECK(moved(co_await write()));
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) {
        return e.advise_memory(one, charon::MemoryAdvice::will_need, tag);
    })));

    const auto how = Open::read | Open::write | Open::create | Open::truncate;
    const auto file = engine.open(path, how).value();
    CHECK(moved(co_await loop.run([=](auto &e, auto tag) {
        return e.write_from_memory(file, 0, one, 6, tag);
    })));
    CHECK(moved(
        co_await loop.run([=](auto &e, auto tag) { return e.read_to_memory(file, 0, two, tag); })));
    CHECK(holds(co_await loop.run([=](auto &e, auto tag) { return e.read_memory(two, 6, tag); })));

    CHECK(completed(
        co_await loop.run([=](auto &e, auto tag) { return e.truncate(file, length, tag); })));
    const auto mapped = engine.reserve(length, 1, Backing::files).value();
    const Granules all{.reservation = mapped};
    CHECK(
        completed(co_await loop.run([=](auto &e, auto tag) { return e.map(all, file, 0, tag); })));
    CHECK(failure(co_await loop.run([=](auto &e, auto tag) {
              return e.read_memory(Granule{mapped, 0}, 6, tag);
          })) == CHARON_ERROR_INVALID_INPUT);
#ifdef __OpenBSD__
    // It writes no file from an untouched page of the same file (docs/quirks.md, Q7).
    const Granule source = one;
#else
    const Granule source{mapped, 0};
#endif
    CHECK(moved(co_await loop.run([=](auto &e, auto tag) {
        return e.write_from_memory(file, length, source, 6, tag);
    })));
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) { return e.unmap(all, tag); })));
    CHECK(holds(co_await loop.read(file, length, 9)));
    CHECK(engine.close(file));
    CHECK(std::remove(path.c_str()) == 0);
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) { return e.decommit(both, tag); })));
    CHECK(failure(co_await loop.run([=](auto &e, auto tag) {
              return e.read_memory(one, 1, tag);
          })) == CHARON_ERROR_INVALID_INPUT);
}

Task paths(const charon::Loop &loop, const std::string base) {
    using charon::At, charon::Links, charon::Open;
    const auto make = [&](const At at) {
        return loop.run([=](auto &engine, auto tag) { return engine.create_directory(at, tag); });
    };
    const auto remove = [&](const At at) {
        return loop.run([=](auto &engine, auto tag) { return engine.remove_file(at, tag); });
    };
    const auto remove_directory = [&](const At at) {
        return loop.run([=](auto &engine, auto tag) { return engine.remove_directory(at, tag); });
    };
    const auto stat = [&](const At at, const Links links) {
        return loop.run([=](auto &engine, auto tag) { return engine.stat(at, links, tag); });
    };
    const auto create = Open::read | Open::write | Open::create | Open::exclusive;

    CHECK(completed(co_await make(base)));
    const auto top = (co_await loop.open(base, Open::read)).value().file().value();
    CHECK(completed(co_await make(At{top, "d"})));
    const At a{top, "a"};
    const At b{top, "b"};
    const At c{top, "c"};
    const auto file = (co_await loop.open(a, create)).value().file().value();
    CHECK(failure(co_await loop.open(a, create)) == CHARON_ERROR_ALREADY_EXISTS);
    CHECK(failure(co_await make(At{file, "b"})) == CHARON_ERROR_NOT_A_DIRECTORY);

    CHECK(
        completed(co_await loop.run([=](auto &e, auto tag) { return e.truncate(file, 12, tag); })));
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) { return e.sync_data(file, tag); })));
    const auto synced = co_await loop.run([=](auto &e, auto tag) { return e.sync(file, tag); });
    CHECK(completed(synced) && !synced->metadata() && !synced->file());
    const auto found = (co_await stat(a, Links::follow)).value().metadata().value();
    CHECK(found.size == 12U && found.kind == charon::FileKind::file && found.modified);

    const auto second = (co_await loop.open(a, Open::read | Open::write)).value().file().value();
    const auto lock = [&](const charon::File which, const charon::Lock how) {
        return loop.run([=](auto &e, auto tag) { return e.lock(which, {}, how, tag); });
    };
    using charon::Lock;
    CHECK(completed(co_await lock(file, Lock::exclusive | Lock::no_wait)));
    CHECK(failure(co_await lock(second, Lock::shared | Lock::no_wait)) == CHARON_ERROR_WOULD_BLOCK);
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) { return e.unlock(file, {}, tag); })));
    CHECK(completed(co_await lock(second, Lock::shared | Lock::no_wait)));
    CHECK(loop.engine().close(second));

    static_cast<void>(optional(co_await loop.run([=](auto &e, auto tag) {
        return e.sync_range(file, {}, charon::SyncStep::write, tag);
    })));
    static_cast<void>(optional(co_await loop.run([=](auto &e, auto tag) {
        return e.advise(file, {}, charon::Advice::random, tag);
    })));
    static_cast<void>(optional(co_await loop.run([=](auto &e, auto tag) {
        return e.allocate(file, {.length = 4096}, charon::Allocation::keep_size, tag);
    })));
    const std::string_view name = "user.charon";
    const std::string path = base + "/a";
    const std::string_view text = "abc";
    const auto value = std::as_bytes(std::span{text});
    if (optional(co_await loop.run([=](auto &e, auto tag) {
            return e.set_attribute(file, name, value, charon::AttributeMode::set, tag);
        }))) {
        const auto again = co_await loop.run([&](auto &e, auto tag) {
            return e.set_attribute(path, name, value, charon::AttributeMode::create, tag);
        });
        // Windows and others cannot create an attribute and refuse to replace it in one step.
        CHECK(
            failure(again) == CHARON_ERROR_ALREADY_EXISTS ||
            failure(again) == CHARON_ERROR_UNSUPPORTED);
        const auto by_file = co_await loop.run(
            [=](auto &e, auto tag) { return e.get_attribute(file, name, 16, tag); });
        CHECK(std::ranges::equal(by_file.value().bytes(), value));
        const auto by_path = co_await loop.run(
            [&](auto &e, auto tag) { return e.get_attribute(path, name, 16, tag); });
        CHECK(std::ranges::equal(by_path.value().bytes(), value));
    }
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) { return e.close(file, tag); })));

    CHECK(completed(co_await loop.run([=](auto &e, auto tag) { return e.rename(a, b, tag); })));
    CHECK(completed(
        co_await loop.run([=](auto &e, auto tag) { return e.link(b, c, Links::follow, tag); })));
#ifndef _WIN32
    const At s{top, "s"};
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) { return e.symlink("b", s, tag); })));
    CHECK(
        (co_await stat(s, Links::no_follow)).value().metadata().value().kind ==
        charon::FileKind::symlink);
    CHECK(completed(co_await remove(s)));
#endif
    CHECK(completed(co_await remove(b)));
    CHECK(completed(co_await remove(c)));
    CHECK(failure(co_await stat(b, Links::follow)) == CHARON_ERROR_NOT_FOUND);
    CHECK(completed(co_await remove_directory(At{top, "d"})));
    CHECK(loop.engine().close(top));
    CHECK(completed(co_await remove_directory(base)));
}

Task vectored(const charon::Loop &loop, const std::string path) {
    using charon::Open;
    const auto how = Open::read | Open::write | Open::create | Open::truncate;
    const auto file = (co_await loop.open(path, how)).value().file().value();
    const std::string_view one = "one";
    const std::string_view two = "two";
    const std::array parts{std::as_bytes(std::span{one}), std::as_bytes(std::span{two})};
    CHECK(completed(co_await loop.run([&](auto &e, auto tag) {
        return e.write_vectored(file, 0, parts, tag);
    })));
    const std::array<std::size_t, 3> lengths{4, 9, 1};
    const auto read = co_await loop.run(
        [&](auto &e, auto tag) { return e.read_vectored(file, 0, lengths, tag); });
    CHECK(completed(read) && read->parts() == 3);
    const auto first = read->part(0);
    CHECK(first.size() == 4 && std::memcmp(first.data(), "onet", 4) == 0);
    CHECK(read->part(1).size() == 2 && read->part(2).empty() && read->part(3).empty());
    const std::array<std::span<const std::byte>, CHARON_MAX_PARTS + 1> many{};
    CHECK(failure(co_await loop.run([&](auto &e, auto tag) {
              return e.write_vectored(file, 0, many, tag);
          })) == CHARON_ERROR_INVALID_INPUT);
    CHECK(!loop.engine().direct_alignment(file).value());
    CHECK(!loop.engine().direct_alignment(charon::File{99}));
    static_cast<void>(optional(co_await loop.run([=](auto &e, auto tag) {
        return e.copy_range(file, 0, file, 10, 3, tag);
    })));
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) {
        return e.transfer(file, 0, file, 10, 3, tag);
    })));
    CHECK(loop.engine().close(file));
    CHECK(std::remove(path.c_str()) == 0);
}

Task lost(const charon::Loop &loop, const std::string path) {
    using charon::Open;
    const auto &engine = loop.engine();
    CHECK(engine.close(engine.open(path, Open::write | Open::create).value()));
    const auto file = engine.open(path, Open::read).value();
    const auto ends = (co_await loop.pipe()).value().pipe().value();
    const std::string_view gone = "gone";
    CHECK(
        completed(co_await loop.write(ends.writer, std::nullopt, std::as_bytes(std::span{gone}))));
    const auto moved = co_await loop.run(
        [=](auto &e, auto tag) { return e.transfer(ends.reader, std::nullopt, file, 0, 4, tag); });
    const auto failed = std::get<charon::Failed>(moved.value().outcome());
    CHECK(failed.transferred == 0);
    // A system that moves the bytes itself refuses before it takes them.
    if (failed.effect == charon::Effect::none) {
        CHECK(failed.lost == 0);
        const auto left = co_await loop.read(ends.reader, std::nullopt, 9);
        CHECK(std::get<charon::Completed>(left.value().outcome()).transferred == 4);
    } else {
        CHECK(failed.effect == charon::Effect::partial_loss && failed.lost == 4);
    }
    CHECK(engine.close(ends.reader) && engine.close(ends.writer) && engine.close(file));
    CHECK(std::remove(path.c_str()) == 0);
}

Task open_only(const charon::Loop &loop) {
    static_cast<void>(co_await loop.open(".", charon::Open::read));
}
/// An open whose coroutine is gone gives its place back.
Task messages(const charon::Loop &loop) {
    using charon::Family;
    const auto &engine = loop.engine();
    const auto found = co_await loop.run(
        [](auto &e, auto tag) { return e.resolve("127.0.0.1", 0, std::nullopt, tag); });
    CHECK(completed(found) && found.value().addresses() >= 1 && found.value().parts() == 0);
    const auto any = found.value().address(0).value();
    CHECK(any.family() == Family::ipv4);

    const auto stream =
        (co_await loop.socket(Family::ipv4, charon::SocketKind::stream)).value().file().value();
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) {
        return e.set_option(stream, charon::StreamOption::ttl, 9, tag);
    })));
    CHECK(!engine.set_option_name(stream, charon::NameOption::congestion, "", charon::Tag{0}));
#ifdef __linux__
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) {
        return e.set_option_name(stream, charon::NameOption::congestion, "cubic", tag);
    })));
#endif
    CHECK(engine.close(stream));

    using charon::SocketSetting;
    const std::array numbers{
        SocketSetting{charon::StreamOption::no_delay, 1},
        SocketSetting{charon::StreamOption::keep_alive_count, 4}};
    const auto set = co_await loop.socket(
        Family::ipv4, charon::SocketKind::stream, charon::SocketOption::none, numbers);
    CHECK(engine.close(set.value().file().value()));
    const std::array ordinary{std::uint8_t{10}, std::uint8_t{1}, std::uint8_t{2}, std::uint8_t{3}};
    const std::array refused{
        SocketSetting{charon::StreamOption::multicast_ttl, 256},
        SocketSetting{charon::NameOption::device, ""},
        SocketSetting::multicast_group(ordinary, 0)};
    for (const SocketSetting &wrong : refused) {
        const auto failed = engine.socket(
            Family::ipv4,
            charon::SocketKind::stream,
            charon::SocketOption::none,
            std::span{&wrong, 1},
            charon::Tag{0});
        CHECK(!failed && failed.error().kind == CHARON_ERROR_INVALID_INPUT);
    }

    const auto made = co_await loop.socket(Family::ipv4, charon::SocketKind::datagram);
    if (made || made.error().kind != CHARON_ERROR_UNSUPPORTED) { // Windows
        const auto socket = made.value().file().value();
        CHECK(completed(
            co_await loop.run([=](auto &e, auto tag) { return e.bind(socket, any, tag); })));
        const auto own = engine.address(socket).value();
        const std::string text = "hello";
        const auto data = std::as_bytes(std::span{text});
        CHECK(completed(co_await loop.run([=](auto &e, auto tag) {
            return e.send_to(socket, data, own, tag);
        })));
        const auto got =
            co_await loop.run([=](auto &e, auto tag) { return e.receive_from(socket, 2, tag); });
        CHECK(completed(got) && got.value().truncated() && got.value().bytes().size() == 2);
        CHECK(got.value().address(0).value().port() == own.port());
        for (const bool addressed : {true, false}) {
            const auto sent = co_await loop.run([=](auto &e, auto tag) {
                return addressed ? e.send_to_zero_copy(socket, data, own, tag)
                                 : e.send_zero_copy(socket, data, tag);
            });
            CHECK(completed(sent));
            const auto whole = co_await loop.run(
                [=](auto &e, auto tag) { return e.receive_from(socket, 9, tag); });
            CHECK(completed(whole) && std::ranges::equal(whole.value().bytes(), data));
            CHECK(completed(
                co_await loop.run([=](auto &e, auto tag) { return e.connect(socket, own, tag); })));
        }
        CHECK(engine.close(socket));
    }
    if (made || made.error().kind != CHARON_ERROR_UNSUPPORTED) { // Windows
        using charon::StreamOption;
#ifdef __linux__
        constexpr bool linux_only = true;
#else
        constexpr bool linux_only = false;
#endif
        const std::array reports{
            SocketSetting{StreamOption::report_hop_limit, 1},
            SocketSetting{StreamOption::report_traffic_class, 1},
            SocketSetting{StreamOption::report_timestamp, 1},
            SocketSetting{StreamOption::report_destination, 1}};
        const std::array from{
            SocketSetting{StreamOption::ttl, 9}, SocketSetting{StreamOption::transmit_reports, 1}};
        const auto make = [&](const std::span<const SocketSetting> settings) {
            return loop.run([=](auto &e, auto tag) {
                return e.socket(
                    charon::Family::ipv4,
                    charon::SocketKind::datagram,
                    charon::SocketOption::none,
                    settings,
                    tag);
            });
        };
        const auto one = co_await make(reports);
        const auto other = co_await make(std::span{from}.first(linux_only ? 2 : 1));
        const auto receiver = one.value().file().value();
        const auto sender = other.value().file().value();
        charon_send_details details{};
        details.source = any.raw();
        CHECK(completed(
            co_await loop.run([=](auto &e, auto tag) { return e.bind(receiver, any, tag); })));
        // FreeBSD takes a source only with a port of the unspecified address.
        const auto anywhere = charon::Address::ipv4({0, 0, 0, 0}, 0);
        CHECK(completed(
            co_await loop.run([=](auto &e, auto tag) { return e.bind(sender, anywhere, tag); })));
        const auto own = engine.address(receiver).value();
        const std::string text = "hello";
        const auto data = std::as_bytes(std::span{text});
        CHECK(completed(co_await loop.run([=](auto &e, auto tag) {
            return e.send_message(sender, data, own, details, tag);
        })));
        const auto got =
            co_await loop.run([=](auto &e, auto tag) { return e.receive_from(receiver, 9, tag); });
        CHECK(completed(got) && std::ranges::equal(got.value().bytes(), data));
        const charon_datagram told = got.value().datagram().value();
        constexpr std::uint32_t all = CHARON_DATAGRAM_TIMESTAMP | CHARON_DATAGRAM_HOP_LIMIT |
                                      CHARON_DATAGRAM_TRAFFIC_CLASS | CHARON_DATAGRAM_DESTINATION;
        CHECK((told.known & all) == all && told.hop_limit == 9 && told.traffic_class == 0);
        const auto report = co_await loop.run(
            [=](auto &e, auto tag) { return e.receive_transmit_report(sender, tag); });
        CHECK(completed(report) == linux_only);
        if (linux_only) {
            CHECK(report.value().datagram().value().transmit_id == 0);
        }
        CHECK(engine.close(receiver) && engine.close(sender));
    }

    const auto pipe = co_await loop.pipe();
    CHECK(pipe.value().parts() == 0 && pipe.value().addresses() == 0);
    const auto ends = pipe.value().pipe().value();
    CHECK(engine.close(ends.reader) && engine.close(ends.writer));
    const auto tee = co_await loop.run(
        [=](auto &e, auto tag) { return e.tee(ends.reader, ends.writer, 1, tag); });
    CHECK(!tee && tee.error().kind == CHARON_ERROR_BAD_DESCRIPTOR);
    const auto splice = co_await loop.run([=](auto &e, auto tag) {
        return e.splice(ends.reader, std::nullopt, ends.writer, std::nullopt, 1, tag);
    });
    CHECK(!splice && splice.error().kind == CHARON_ERROR_BAD_DESCRIPTOR);
}

#ifndef _WIN32
Task start(const charon::Loop &loop, const charon::Command command) {
    static_cast<void>(co_await loop.spawn(command));
}

constexpr std::array signals_to_take{charon::Signal::terminate, charon::real_time_signal(0)};

/// main() blocked the first of them before any thread started.
Task signals(charon::Loop &loop) {
    const auto wait = [&](const std::span<const charon::Signal> set) {
        return loop.run([=](auto &e, auto tag) { return e.wait_signal(set, tag); });
    };
    const auto spawned =
        co_await loop.spawn(charon::Command{"/bin/sh"}.argument("-c").argument("kill -TERM $PPID"));
    const auto child = spawned.value().child().value();
    const auto came = co_await wait(std::span{signals_to_take}.first(1));
    CHECK(completed(came));
    const charon_signal signal = came.value().signal().value();
    CHECK(charon::Signal{signal.signal} == charon::Signal::terminate);
    CHECK(signal.known == 0 || signal.sender == child.id);
    CHECK(loop.engine().release(child.child));
    CHECK(failure(co_await wait({})) == CHARON_ERROR_INVALID_INPUT);
    const std::array<charon::Signal, 129> many{};
    CHECK(failure(co_await wait(many)) == CHARON_ERROR_INVALID_INPUT);
    // Nothing blocked the second one.
    CHECK(failure(co_await wait(signals_to_take)) == CHARON_ERROR_INVALID_INPUT);
}

/// The children are shells.
Task processes(charon::Loop &loop) {
    using charon::Exit;
    using charon::Signal;
    const auto &engine = loop.engine();
    const auto input = (co_await loop.pipe()).value().pipe().value();
    const auto output = (co_await loop.pipe()).value().pipe().value();
    const auto spawned = co_await loop.spawn(
        charon::Command{"/bin/sh"}
            .argument("-c")
            .argument("cat; echo \" $1 $CPP $PWD\"; exit 7")
            .argument("sh")
            .argument("two words")
            .variable("CPP", "a=b")
            .variable("PATH", "/usr/bin:/bin")
            .directory("/usr")
            .input(input.reader)
            .output(output.writer)
            .error(output.writer));
    CHECK(completed(spawned) && spawned.value().child().value().id != 0);
    const auto child = spawned.value().child().value().child;
    CHECK(engine.close(input.reader).error().kind == CHARON_ERROR_BAD_DESCRIPTOR);
    const std::string text = "hello";
    CHECK(
        completed(co_await loop.write(input.writer, std::nullopt, std::as_bytes(std::span{text}))));
    CHECK(engine.close(input.writer));
    std::string report;
    while (true) {
        const auto part = co_await loop.read(output.reader, std::nullopt, 100);
        CHECK(completed(part));
        if (part.value().bytes().empty()) {
            break;
        }
        for (const std::byte byte : part.value().bytes()) {
            report.push_back(std::to_integer<char>(byte));
        }
    }
    CHECK(report == "hello two words a=b /usr\n");
    CHECK(engine.close(output.reader));
    for (const auto how : {charon::ChildWait::observe, charon::ChildWait::reap}) {
        const auto ended =
            co_await loop.run([=](auto &e, auto tag) { return e.wait_child(child, how, tag); });
        CHECK((completed(ended) && ended.value().exit() == Exit{.code = 7, .signal = 0}));
    }
    CHECK(engine.release(child).error().kind == CHARON_ERROR_BAD_DESCRIPTOR);

    const auto held = (co_await loop.pipe()).value().pipe().value();
    const auto cat = co_await loop.spawn(charon::Command{"/bin/cat"}.input(held.reader));
    const auto sleeper = cat.value().child().value().child;
    CHECK(engine.signal(sleeper, Signal::terminate));
    const auto ended = co_await loop.run(
        [=](auto &e, auto tag) { return e.wait_child(sleeper, charon::ChildWait::reap, tag); });
    CHECK((ended.value().exit() == Exit{.code = 0, .signal = 15}));
    CHECK(engine.close(held.writer));

    const auto missing = co_await loop.spawn(charon::Command{"/no such program"});
    CHECK(failure(missing) == CHARON_ERROR_NOT_FOUND);
    const auto split =
        co_await loop.spawn(charon::Command{"/bin/cat"}.argument(std::string_view{"a\0b", 3}));
    CHECK(failure(split) == CHARON_ERROR_INVALID_INPUT);

    // The loop ends the child of a coroutine that is gone. Otherwise the pipe below never ends.
    const auto kept = (co_await loop.pipe()).value().pipe().value();
    const auto lost = (co_await loop.pipe()).value().pipe().value();
    {
        const Task gone =
            start(loop, charon::Command{"/bin/cat"}.input(kept.reader).output(lost.writer));
        std::this_thread::sleep_for(50ms);
        CHECK(!gone.done());
    }
    const auto rest = co_await loop.read(lost.reader, std::nullopt, 1);
    CHECK(completed(rest) && rest.value().bytes().empty());
    CHECK(engine.close(kept.writer) && engine.close(lost.reader));
}

Task receive(const charon::Loop &loop, const charon::File socket) {
    static_cast<void>(co_await loop.receive_files(socket, 1));
}
#endif

Task passing(const charon::Loop &loop) {
    const auto &engine = loop.engine();
    const auto pipe = co_await loop.pipe();
    const auto ends = pipe.value().pipe().value();
    const std::array files{ends.writer, ends.writer};
#ifdef _WIN32
    const auto refused = co_await loop.receive_files(ends.reader, 1);
    CHECK(!refused && refused.error().kind == CHARON_ERROR_UNSUPPORTED);
#else
    // A relative path, because the system limits its length.
    const std::string path = "cpp.socket";
    std::filesystem::remove(path);
    const auto address = charon::Address::unix_path(path);
    const auto stream = charon::SocketKind::stream;
    const auto listener =
        (co_await loop.socket(charon::Family::unix_path, stream)).value().file().value();
    const auto client =
        (co_await loop.socket(charon::Family::unix_path, stream)).value().file().value();
    CHECK(completed(
        co_await loop.run([=](auto &e, auto tag) { return e.bind(listener, address, tag); })));
    CHECK(completed(
        co_await loop.run([=](auto &e, auto tag) { return e.listen(listener, 1, tag); })));
    CHECK(completed(
        co_await loop.run([=](auto &e, auto tag) { return e.connect(client, address, tag); })));
    std::filesystem::remove(path);
    const auto server = (co_await loop.accept(listener)).value().file().value();

    // The loop closes the file of a coroutine that is gone. Otherwise the pipe below never ends.
    CHECK(completed(co_await loop.run([&](auto &e, auto tag) {
        return e.send_files(server, 0, std::span{files}.first(1), tag);
    })));
    {
        const Task lost = receive(loop, client);
        std::this_thread::sleep_for(50ms);
        CHECK(!lost.done());
    }
    CHECK(completed(co_await loop.sleep(1ms)));

    CHECK(completed(co_await loop.run([&](auto &e, auto tag) {
        return e.send_files(client, 200, files, tag);
    })));
    CHECK(engine.close(client) && engine.close(ends.writer));

    const auto received = co_await loop.receive_files(server, 16);
    CHECK(completed(received) && received.value().marker() == 200 && received.value().files() == 2);
    CHECK(received.value().file(2).error().kind == CHARON_ERROR_NOT_FOUND);
    const std::string text = "hello";
    const auto data = std::as_bytes(std::span{text});
    CHECK(completed(co_await loop.write(received.value().file(1).value(), std::nullopt, data)));
    CHECK(engine.close(received.value().file(0).value()));
    CHECK(engine.close(received.value().file(1).value()));
    const auto got = co_await loop.read(ends.reader, std::nullopt, 9);
    CHECK(completed(got) && std::ranges::equal(got.value().bytes(), data));
    const auto rest = co_await loop.read(ends.reader, std::nullopt, 9);
    CHECK(completed(rest) && rest.value().bytes().empty());

    const auto end = co_await loop.receive_files(server, 16);
    CHECK(completed(end) && !end.value().marker() && end.value().files() == 0);
    CHECK(engine.close(server) && engine.close(listener) && engine.close(ends.reader));
#endif
    const std::array<charon::File, 17> many{};
    CHECK(
        engine.send_files(many[0], 0, many, charon::Tag{0}).error().kind ==
        CHARON_ERROR_INVALID_INPUT);
}

Task sockets(const charon::Loop &loop) {
    using charon::Address;
    using charon::Family;
    using charon::Ready;
    using charon::SocketKind;
    using charon::SocketOption;
    const auto &engine = loop.engine();
    std::array<std::uint8_t, 16> loopback{};
    loopback.back() = 1;
    const auto listener =
        (co_await loop.socket(Family::ipv6, SocketKind::stream, SocketOption::ipv6_only))
            .value()
            .file()
            .value();
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) {
        return e.bind(listener, Address::ipv6(loopback, 0), tag);
    })));
    CHECK(completed(
        co_await loop.run([=](auto &e, auto tag) { return e.listen(listener, 8, tag); })));
    const Address address = engine.address(listener).value();
    CHECK(address.family() == Family::ipv6 && address.port() != 0);
    CHECK(std::ranges::equal(address.bytes(), loopback));

    const auto client =
        (co_await loop.socket(
             Family::ipv6, SocketKind::stream, SocketOption::no_delay | SocketOption::keep_alive))
            .value()
            .file()
            .value();
    CHECK(engine.peer_address(client).error().kind == CHARON_ERROR_NOT_CONNECTED);
    CHECK(completed(
        co_await loop.run([=](auto &e, auto tag) { return e.connect(client, address, tag); })));
    const auto server = (co_await loop.accept(listener)).value().file().value();
    CHECK(engine.peer_address(server).value().port() == engine.address(client).value().port());

    const std::string text = "hello";
    const auto data = std::as_bytes(std::span{text});
    const auto sent =
        co_await loop.run([=](auto &e, auto tag) { return e.send(client, data, tag); });
    if (!sent && sent.error().kind == CHARON_ERROR_UNSUPPORTED) {
        CHECK(completed(co_await loop.write(client, std::nullopt, data)));
    } else {
        CHECK(completed(sent));
    }
    const auto polled =
        co_await loop.run([=](auto &e, auto tag) { return e.poll(server, Ready::read, tag); });
    if (polled || polled.error().kind != CHARON_ERROR_UNSUPPORTED) {
        CHECK((std::to_underlying(polled.value().ready()) & std::to_underlying(Ready::read)) != 0);
    }
    const auto received =
        co_await loop.run([=](auto &e, auto tag) { return e.receive(server, 100, tag); });
    CHECK(std::ranges::equal(received.value().bytes(), data));
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) {
        return e.shutdown(client, charon::Shutdown::send, tag);
    })));
    const auto end =
        co_await loop.run([=](auto &e, auto tag) { return e.receive(server, 100, tag); });
    CHECK(completed(end) && end.value().bytes().empty());

    CHECK(failure(co_await loop.run([=](auto &e, auto tag) {
              return e.bind(client, Address::unix_path(std::string(109, 'a')), tag);
          })) == CHARON_ERROR_INVALID_INPUT);
    CHECK(engine.close(client) && engine.close(server) && engine.close(listener));
}

Task streams(const charon::Loop &loop) {
    using charon::Address, charon::Family, charon::SocketKind;
    const auto &engine = loop.engine();
    const auto listener =
        (co_await loop.socket(Family::ipv4, SocketKind::stream)).value().file().value();
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) {
        return e.bind(listener, Address::ipv4({127, 0, 0, 1}, 0), tag);
    })));
    CHECK(completed(
        co_await loop.run([=](auto &e, auto tag) { return e.listen(listener, 64, tag); })));
    const Address address = engine.address(listener).value();
    const auto connect = [&](const charon::File socket) {
        return loop.run([=](auto &e, auto tag) { return e.connect(socket, address, tag); });
    };

    // More than the engine gives without new credit.
    constexpr std::size_t many = 40;
    std::array<charon::File, many> clients{};
    std::array<charon::File, many> servers{};
    {
        const auto connections = loop.accept_stream(listener).value();
        for (std::size_t i = 0; i < many; ++i) {
            clients.at(i) =
                (co_await loop.socket(Family::ipv4, SocketKind::stream)).value().file().value();
            CHECK(completed(co_await connect(clients.at(i))));
            const auto accepted = co_await connections.next();
            CHECK(accepted.value().more());
            servers.at(i) = accepted.value().file().value();
        }
        connections.cancel();
        const auto last = (co_await connections.next()).value();
        CHECK(!last.more() && !last.file());
        CHECK(std::holds_alternative<charon::Canceled>(last.outcome()));
        CHECK((co_await connections.next()).error().kind == CHARON_ERROR_CLOSED);
    }

    const std::string text(50'000, 'x');
    const auto data = std::as_bytes(std::span{text});
    std::size_t received = 0;
    {
        const auto parts = loop.receive_stream(servers[0]).value();
        const auto written = co_await loop.write(clients[0], std::nullopt, data);
        const std::size_t sent = std::get<charon::Completed>(written.value().outcome()).transferred;
        CHECK(sent != 0 && engine.close(clients[0]));
        while (true) {
            const auto part = (co_await parts.next()).value();
            if (!part.more()) {
                CHECK(std::holds_alternative<charon::Completed>(part.outcome()));
                break;
            }
            CHECK(std::ranges::equal(part.bytes(), data.subspan(received, part.bytes().size())));
            received += part.bytes().size();
        }
        CHECK(received == sent);
    }

    const auto ends = (co_await loop.pipe()).value().pipe().value();
#ifdef _WIN32
    CHECK(loop.read_stream(ends.reader).error().kind == CHARON_ERROR_UNSUPPORTED);
#else
    CHECK(completed(co_await loop.write(ends.writer, std::nullopt, data.first(4))));
    {
        const auto parts = loop.read_stream(ends.reader).value();
        const auto part = (co_await parts.next()).value();
        CHECK(part.more() && part.bytes().size() == 4);
    }
#endif

    // Nobody takes this connection, so the loop closes it.
    const auto client =
        (co_await loop.socket(Family::ipv4, SocketKind::stream)).value().file().value();
    {
        const auto connections = loop.accept_stream(listener).value();
        CHECK(completed(co_await connect(client)));
        CHECK(completed(co_await loop.sleep(20ms)));
    }
    const auto end =
        co_await loop.run([=](auto &e, auto tag) { return e.receive(client, 1, tag); });
    CHECK(end.value().bytes().empty());
    CHECK(engine.close(client) && engine.close(servers[0]) && engine.close(ends.writer));
    for (std::size_t i = 1; i < many; ++i) {
        CHECK(engine.close(clients.at(i)) && engine.close(servers.at(i)));
    }
    // The engine closes `listener` and the reader, which a stream may still use.
}

/// Waits on a stream until its owner destroys it.
Task accept_long(const charon::Loop &loop) {
    const auto listener = (co_await loop.socket(charon::Family::ipv4, charon::SocketKind::stream))
                              .value()
                              .file()
                              .value();
    CHECK(completed(co_await loop.run([=](auto &e, auto tag) {
        return e.bind(listener, charon::Address::ipv4({127, 0, 0, 1}, 0), tag);
    })));
    CHECK(completed(
        co_await loop.run([=](auto &e, auto tag) { return e.listen(listener, 8, tag); })));
    const auto connections = loop.accept_stream(listener).value();
    static_cast<void>(co_await connections.next());
    CHECK(false);
}

void abandoned_opens() {
    charon::Loop loop{charon::Engine::start({.capacity = 1}).value()};
    for (int turn = 0; turn < 50; ++turn) {
        {
            const Task task = open_only(loop);
            CHECK(!task.done());
        }
        CHECK(loop.run_once(20s).value());
    }
    CHECK(loop.engine().open(".", charon::Open::read));
}

void scoped_offloads(const charon::Engine &engine) {
    std::string text;
    int number = 0;
    const auto local = charon::OffloadPlace::local;
    CHECK(engine.scoped_offload(local, [&] { text = "borrowed"; }, [&] { number = 7; }));
    CHECK(text == "borrowed" && number == 7);
    bool caught = false;
    try {
        static_cast<void>(engine.scoped_offload(
            local, [] [[noreturn]] { throw std::runtime_error{"no"}; }, [&] { number = 8; }));
    } catch (const std::runtime_error &) {
        caught = true;
    }
    CHECK(caught && number == 8);
    // Only a library with the feature `rayon` has the place.
    const auto rayon = engine.scoped_offload(charon::OffloadPlace::rayon, [&] { number = 9; });
    CHECK(rayon ? number == 9 : rayon.error().kind == CHARON_ERROR_UNSUPPORTED && number == 8);
}

Task offloads(const charon::Loop &loop) {
    const auto text = co_await loop.offload([] { return std::string(100, 'x'); });
    CHECK(text.value().size() == 100);
    const auto nothing = co_await loop.offload([] {});
    CHECK(nothing.has_value());
    bool caught = false;
    try {
        static_cast<void>(
            co_await loop.offload([] [[noreturn]] { throw std::runtime_error{"no"}; }));
    } catch (const std::runtime_error &) {
        caught = true;
    }
    CHECK(caught);
}

bool canceled(const charon::Result<charon::Completion> &result) {
    return result && std::holds_alternative<charon::Canceled>(result->outcome());
}

/// Each operation ends once, also if it ends as it is canceled.
void cancel_races(const charon::Engine &engine) {
    for (int turn = 0; turn < 200; ++turn) {
        const auto operation =
            engine.sleep(std::chrono::microseconds{turn}, charon::Tag{0}).value();
        const auto asked = engine.cancel(operation);
        CHECK(asked || asked.error().kind == CHARON_ERROR_NOT_FOUND);
        const auto ended = engine.wait(20s);
        CHECK(completed(ended) || (asked && canceled(ended)));
    }
    CHECK(engine.wait(0s).error().kind == CHARON_ERROR_TIMED_OUT);
}

Task sleep_long(const charon::Loop &loop, bool &resumed) {
    static_cast<void>(co_await loop.sleep(std::chrono::hours{1'000'000'000}));
    resumed = true;
}

Task chains(const charon::Loop &loop, const std::string path) {
    using charon::Open;
    const auto &engine = loop.engine();
    const auto how = Open::read | Open::write | Open::create | Open::truncate;
    const charon::File file = engine.open(path, how).value();
    const charon::File reader = engine.open(path, Open::read).value();
    const auto write = [&](const charon::File to, const std::string_view text) {
        return loop.write(to, 0, std::as_bytes(std::span{text}));
    };
    const auto sync = [=](auto &e, auto tag) { return e.sync(file, tag); };
    const auto [first, later, synced, read] = co_await loop.chain(
        write(file, "first"), write(file, "later"), loop.run(sync), loop.read(file, 0, 10));
    CHECK(completed(first) && completed(later) && completed(synced) && completed(read));
    CHECK(std::memcmp(read->bytes().data(), "later", 5) == 0);

    const auto [refused, lost] = co_await loop.chain(write(reader, "no"), write(file, "no"));
    CHECK(failure(refused) != CHARON_ERROR_NONE && canceled(lost));
    const auto [before, piped] = co_await loop.chain(write(file, "no"), loop.pipe());
    CHECK(failure(before) == CHARON_ERROR_UNSUPPORTED);
    CHECK(failure(piped) == CHARON_ERROR_UNSUPPORTED);
    const auto kept = co_await loop.read(file, 0, 10);
    CHECK(std::memcmp(kept->bytes().data(), "later", 5) == 0);

    const auto [slept, deadline] = co_await loop.chain(
        loop.sleep(1h), loop.run([](auto &e, auto tag) { return e.deadline(5ms, tag); }));
    if (engine.supports("LinkTimeout").value()) {
        CHECK(canceled(slept) && completed(deadline));
    } else {
        CHECK(failure(slept) == CHARON_ERROR_UNSUPPORTED);
        CHECK(failure(deadline) == CHARON_ERROR_UNSUPPORTED);
    }
    CHECK(engine.close(reader));
    CHECK(engine.close(file));
    CHECK(std::remove(path.c_str()) == 0);
}

/// Waits in a chain until its owner destroys it.
Task chain_long(const charon::Loop &loop, bool &resumed) {
    static_cast<void>(co_await loop.chain(loop.sleep(1h), loop.sleep(1h)));
    resumed = true;
}

/// Waits for a word, and named pipes, which only Windows has.
void words_and_pipes() {
    using charon::Open;
    const auto engine = charon::Engine::start({.quirks = charon::Quirk::pool_may_wait}).value();
    const auto word = charon::Word::create(7).value();
    CHECK(word.add(1) == 7 && word.load() == 8);
    const charon::Tag tag{1};
    CHECK(engine.wait_word(word, 7, tag));
    CHECK(failure(engine.wait(10s)) == CHARON_ERROR_WOULD_BLOCK);
    CHECK(engine.wait_word(word, 8, charon::Tag{2}));
    // The wait begins at some time.
    for (bool ended = false, woke = false; !ended || !woke;) {
        if (!woke) {
            CHECK(engine.wake_word(word, 1, tag));
        }
        const auto done = engine.wait(10s);
        CHECK(completed(done));
        ended = ended || done->tag() != tag;
        woke = woke || (done->tag() == tag && done->value() == 1);
    }
    word.store(9);
    CHECK(word.load() == 9);

    static constexpr std::string_view name = R"(\\.\pipe\charon-cpp-client)";
    const auto server = engine.pipe_server(name, Open::read | Open::write | Open::exclusive);
#ifdef _WIN32
    CHECK(engine.connect_pipe(server.value(), tag));
    const auto client = engine.open(name, Open::read | Open::write).value();
    CHECK(completed(engine.wait(10s)));
    CHECK(engine.disconnect_pipe(server.value(), tag));
    CHECK(completed(engine.wait(10s)));
    CHECK(engine.close(client));
    CHECK(engine.close(server.value()));
#else
    CHECK(server.error().kind == CHARON_ERROR_UNSUPPORTED);
    CHECK(!engine.connect_pipe(charon::File{1}, tag));
    CHECK(!engine.disconnect_pipe(charon::File{1}, tag));
#endif
}

/// A change of a file, and what a file refuses because it is no device.
void devices(const std::string &path) {
    using charon::Change, charon::LineEvent, charon::Open, charon::SerialQueue,
        charon::SmbusTransfer;
    const auto engine = charon::Engine::start({}).value();
    const auto file =
        engine.open(path, Open::read | Open::write | Open::create | Open::truncate).value();
    const charon::Tag tag{1};
    const auto watch = engine.watch(file, Change::write | Change::delete_, tag);
    if (!watch) {
        // Windows watches only directories.
        CHECK(watch.error().kind == CHARON_ERROR_UNSUPPORTED);
    } else {
        const std::string text = "new";
        CHECK(engine.write(file, 0, std::as_bytes(std::span{text}), charon::Tag{2}));
        for (int index = 0; index < 2; index++) {
            const auto done = engine.wait(10s);
            CHECK(completed(done));
            CHECK(done->tag() != tag || done->changes() == Change::write);
        }
    }
    const auto refused = [&](const charon::Result<charon::Operation> &started) {
        CHECK(!started || failure(engine.wait(10s)) != CHARON_ERROR_NONE);
    };
    refused(engine.configure_serial(file, {.baud = 9600}, tag));
    refused(engine.discard_serial(file, SerialQueue::received | SerialQueue::unsent, tag));
    refused(engine.set_exclusive(file, true, tag));
    refused(engine.drain_serial(file, tag));
    refused(engine.wait_serial(file, LineEvent::cts | LineEvent::ring, tag));
    refused(engine.wait_fence(file, tag));
    refused(engine.i2c_functions(file, tag));
    refused(engine.select_i2c(file, 8, tag));
    refused(engine.transfer_smbus(file, SmbusTransfer::read_byte, 1, 0, tag));
    CHECK(
        engine.transfer_smbus(file, SmbusTransfer::send_byte, 0, 256, tag).error().kind ==
        CHARON_ERROR_INVALID_INPUT);
    CHECK(engine.close(file));
    CHECK(std::remove(path.c_str()) == 0);
}

// The library is built without charon_hazmat.
void raw(const std::string &path) {
    using charon::MemoryUse, charon::Open, charon::RawArgument;
    constexpr int get_flags = 3;
    const auto engine = charon::Engine::start({}).value();
    const auto file = engine.open(path, Open::write | Open::create).value();
    const charon::Tag tag{1};
    const auto known = engine.fcntl(file, get_flags, std::nullopt, tag);
#ifdef _WIN32
    CHECK(known.error().kind == CHARON_ERROR_UNSUPPORTED);
#else
    CHECK(known);
    const auto done = engine.wait(10s);
    CHECK((std::get<charon::Completed>(done->outcome()).transferred & 3) == 1);
    CHECK(engine.unsafe_fcntl(file, get_flags, {}, tag));
    CHECK(completed(engine.wait(10s)));
    CHECK(engine.fcntl(file, get_flags, 1, tag).error().kind == CHARON_ERROR_INVALID_INPUT);
#endif
#if defined(__linux__) || defined(__APPLE__)
    // F_GETLK, and in struct flock the place of l_type with F_RDLCK, which becomes F_UNLCK.
#ifdef __linux__
    constexpr int get_lock = 5;
    constexpr std::size_t kind = 0;
    constexpr std::byte shared{0};
#else
    constexpr int get_lock = 7;
    constexpr std::size_t kind = 20;
    constexpr std::byte shared{1};
#endif
    std::array<std::byte, 32> lock{};
    lock.at(kind) = shared;
    CHECK(engine.unsafe_fcntl(file, get_lock, charon::RawMemory{lock, MemoryUse::read_write}, tag));
    const auto unlocked = engine.wait(10s);
    CHECK(completed(unlocked) && unlocked->bytes().size() == lock.size());
    CHECK(unlocked->bytes()[kind] == std::byte{2});
#endif
    const std::array<std::byte, 16> bytes{};
    const RawArgument memory = charon::RawMemory{bytes, MemoryUse::read_write};
    CHECK(engine.unsafe_ioctl(file, 0, memory, tag).error().kind == CHARON_ERROR_UNSUPPORTED);
    CHECK(engine.unsafe_ioctl(file, 0, 1, tag).error().kind == CHARON_ERROR_UNSUPPORTED);
    CHECK(
        engine.unsafe_uring_command(file, 0, bytes, {}, tag).error().kind ==
        CHARON_ERROR_UNSUPPORTED);
    CHECK(engine.close(file));
    CHECK(std::remove(path.c_str()) == 0);
}

void blocking() {
    const charon::Config config{
        .capacity = 1, .quirks = charon::Quirk::open_may_modify_at_fd_limit};
    auto engine = charon::Engine::start(config).value();
    CHECK(engine.supports("Read").value());
    CHECK(
        engine.offload(nullptr, nullptr, charon::Tag{0}).error().kind ==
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
    CHECK(!charon::block_signals({}));
#ifndef _WIN32
    CHECK(charon::block_signals(std::span{signals_to_take}.first(1)));
#endif
    blocking();
    devices(std::string{arguments[1]} + ".devices");
    raw(std::string{arguments[1]} + ".raw");
    words_and_pipes();
    abandoned_opens();
    auto loop = make_loop();
    {
        const Task task = files(loop, arguments[1]);
        finish(loop, task);
        const Task names = paths(loop, std::string{arguments[1]} + "-directory");
        finish(loop, names);
        const Task granules = memory(loop, std::string{arguments[1]} + "-memory");
        finish(loop, granules);
        const Task parts = vectored(loop, arguments[1]);
        finish(loop, parts);
        const Task loss = lost(loop, std::string{arguments[1]} + "-lost");
        finish(loop, loss);
        const Task connections = sockets(loop);
        finish(loop, connections);
        const Task several = streams(loop);
        finish(loop, several);
#ifndef _WIN32
        const Task taken = signals(loop);
        finish(loop, taken);
        const Task children = processes(loop);
        finish(loop, children);
#endif
        const Task passed = passing(loop);
        finish(loop, passed);
        const Task datagrams = messages(loop);
        finish(loop, datagrams);
        scoped_offloads(loop.engine());
        cancel_races(loop.engine());
        const Task work = offloads(loop);
        finish(loop, work);
        const Task ordered = chains(loop, std::string{arguments[1]} + ".chains");
        finish(loop, ordered);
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
        const Task task = chain_long(loop, resumed);
        CHECK(!loop.run_once(1ms).value());
    }
    for (int step = 0; step < 2; ++step) {
        CHECK(loop.run_once(20s).value());
    }
    CHECK(!resumed);
    {
        // A loop may go before a coroutine that waits on it.
        std::optional<charon::Loop> brief{make_loop()};
        const Task task = sleep_long(*brief, resumed);
        const Task stream = accept_long(*brief);
        // The socket, its address, and that it listens.
        for (int step = 0; step < 3; ++step) {
            CHECK(brief->run_once(20s).value());
        }
        brief.reset();
        CHECK(!task.done() && !stream.done());
    }
    CHECK(!resumed);
    return 0;
}
