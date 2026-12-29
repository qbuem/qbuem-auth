// Hours of logins, sessions and tokens. Not a test of ctest:
//
//     build/tests/qbuem_auth_soak SECONDS [FAILURES]
//
// A provider that answers right, wrong, too late or not at all, is away for a moment every minute, and changes its keys. Servers
// with this library, and browsers of which each has its own user: nobody may ever be taken for another one, and nothing that is
// forged may be accepted. With FAILURES some allocation fails about so many times a second, in any thread.
// It ends with 1 if something was wrong, if somebody waits for ever, or if there is more memory or there are more files in the
// last quarter than there were in the second one.
#include <qbuem/auth/id_tokens.hpp>
#include <qbuem/auth/oauth.hpp>
#include <qbuem/auth/session.hpp>
#include <qbuem/auth/tokens.hpp>

#include <qbuem/core/awaiters.hpp>
#include <qbuem/core/dispatcher.hpp>
#include <qbuem/http/fetch.hpp>
#include <qbuem/qbuem_stack.hpp>
#include <qbuem/url.hpp>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <new>
#include <random>
#include <string>
#include <thread>
#include <unistd.h>
#include <vector>

#ifdef __APPLE__
#include <malloc/malloc.h>
#else
#include <malloc.h>
#endif

namespace {
std::atomic<long> g_until_one_fails{-1}; // allocations. Negative: none
std::atomic<long> g_have_failed{0};

void *take(std::size_t n, std::size_t alignment) {
  if (g_until_one_fails.load(std::memory_order_relaxed) >= 0 && g_until_one_fails.fetch_sub(1, std::memory_order_relaxed) == 0) {
    ++g_have_failed;
    throw std::bad_alloc();
  }
  if (n == 0) n = 1;
  void *p = alignment <= alignof(std::max_align_t) ? std::malloc(n) : std::aligned_alloc(alignment, (n + alignment - 1) / alignment * alignment);
  if (p == nullptr) throw std::bad_alloc();
  return p;
}
} // namespace

#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic ignored "-Wmismatched-new-delete" // where it sees only one of the two
#endif
void *operator new(std::size_t n) { return take(n, 1); }
void *operator new[](std::size_t n) { return take(n, 1); }
void *operator new(std::size_t n, std::align_val_t a) { return take(n, static_cast<std::size_t>(a)); }
void *operator new[](std::size_t n, std::align_val_t a) { return take(n, static_cast<std::size_t>(a)); }
void operator delete(void *p) noexcept { std::free(p); }
void operator delete[](void *p) noexcept { std::free(p); }
void operator delete(void *p, std::size_t /*n*/) noexcept { std::free(p); }
void operator delete[](void *p, std::size_t /*n*/) noexcept { std::free(p); }
void operator delete(void *p, std::align_val_t /*a*/) noexcept { std::free(p); }
void operator delete[](void *p, std::align_val_t /*a*/) noexcept { std::free(p); }
void operator delete(void *p, std::size_t /*n*/, std::align_val_t /*a*/) noexcept { std::free(p); }
void operator delete[](void *p, std::size_t /*n*/, std::align_val_t /*a*/) noexcept { std::free(p); }

using namespace qbuem;
using namespace qbuem::auth;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

namespace {

std::atomic<bool> g_over{false};
std::atomic<int> g_running{0};
std::atomic<long> g_wrong{0};
std::atomic<long> g_away{0}; ///< Odd: the provider is not there.

std::atomic<long> g_no_port{0}; ///< The system had none left. That is no mistake of the library, but too many programs at once.
bool is_no_port(std::string_view said) {
  if (!said.contains(std::make_error_code(std::errc::address_not_available).message())) return false;
  ++g_no_port;
  return true;
}

/// What may be an excuse for a login that fails, but never for a wrong one that succeeds.
struct Since {
  long away = g_away, no_memory = g_have_failed;
  [[nodiscard]] bool is_excused() const { return away % 2 != 0 || away != g_away || no_memory != g_have_failed; }
};
struct Count {
  const char *name;
  std::atomic<long> done{0}, excused{0}, late{0}, us{0};
};
Count g_logins{"logins"}, g_refused{"refused"}, g_sessions{"sessions"}, g_id_tokens{"id tokens"}, g_forged{"forged"}, g_tokens{"tokens"};

void wrong(const std::string &what) {
  ++g_wrong;
  std::printf("WRONG %s\n", what.c_str());
  std::fflush(stdout);
}

// ─── The provider ────────────────────────────────────────────────────────────

class Key {
public:
  explicit Key(std::string name) : kid(std::move(name)), key_(EVP_RSA_gen(2048)) {}
  Key(const Key &) = delete;
  Key &operator=(const Key &) = delete;
  ~Key() { EVP_PKEY_free(key_); }
  [[nodiscard]] std::string jwk() const {
    BIGNUM *n = nullptr;
    EVP_PKEY_get_bn_param(key_, "n", &n);
    std::vector<uint8_t> bytes(static_cast<size_t>(BN_num_bytes(n)));
    BN_bn2bin(n, bytes.data());
    BN_free(n);
    return R"({"kty":"RSA","alg":"RS256","use":"sig","e":"AQAB","kid":")" + kid + R"(","n":")" + crypto::base64url_encode(std::span<const uint8_t>(bytes), false) + "\"}";
  }
  [[nodiscard]] std::string sign(const std::string &payload) const {
    const std::string header = R"({"alg":"RS256","kid":")" + kid + "\"}";
    const std::string input = crypto::base64url_encode(std::string_view(header), false) + '.' + crypto::base64url_encode(std::string_view(payload), false);
    size_t size = 256;
    std::vector<uint8_t> signature(size);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key_);
    EVP_DigestSign(ctx, signature.data(), &size, reinterpret_cast<const uint8_t *>(input.data()), input.size());
    EVP_MD_CTX_free(ctx);
    return input + '.' + crypto::base64url_encode(std::span<const uint8_t>(signature), false);
  }
  std::string kid;

private:
  EVP_PKEY *key_;
};

struct Keys {
  std::mutex mutex;
  std::shared_ptr<const Key> now = std::make_shared<Key>("k0"), next;
  int asked = 0;
  std::shared_ptr<const Key> current() {
    const std::scoped_lock lock(mutex);
    return now;
  }
  std::string published() {
    const std::scoped_lock lock(mutex);
    return "{\"keys\":[" + now->jwk() + (next ? "," + next->jwk() : "") + "]}";
  }
};

std::string field(std::string_view text, std::string_view name) {
  const std::string start = std::string(name) + '=';
  size_t at = text.starts_with(start) ? 0 : text.find('&' + start);
  if (const size_t q = text.find('?' + start); q != std::string_view::npos) at = q;
  if (at == std::string_view::npos) return {};
  at = text.find('=', at) + 1;
  return url_decode(text.substr(at, text.find('&', at) - at));
}

/// The code says how it shall answer, and about whom: "ok-7", "late-7" and so on. The access token is the same text.
Task<void> give_token(const Request &q, Response &r) {
  const std::string code = field(q.body(), "code");
  if (code.starts_with("late-")) co_await sleep(1500);
  if (code.starts_with("error-")) r.status(500).body("sorry");
  else if (code.starts_with("no-")) r.status(400).body(R"({"error":"invalid_grant"})");
  else if (code.starts_with("junk-")) r.body(R"({"access_token":)");
  else r.body(R"({"access_token":")" + code + R"(","token_type":"Bearer","expires_in":3600})");
}
Task<void> give_user(const Request &q, Response &r) {
  const std::string_view who = middleware::bearer_token(q.header("Authorization"));
  const size_t dash = who.find('-');
  if (dash == std::string_view::npos || who.starts_with("nobody-")) r.body(R"({"sub":null})");
  else r.body(R"({"sub":"u)" + std::string(who.substr(dash + 1)) + R"(","email":"a@b","name":")" + std::string(who.size() * 20, 'n') + "\"}");
  co_return;
}

/// An App in the background.
class Server {
public:
  explicit Server(const std::function<void(App &)> &routes, uint16_t port = 0) : app_(2) {
    app_.set_signal_handling(false);
    routes(app_);
    thread_ = std::thread([this, port] {
      const auto r = app_.listen(port);
      if (!r && r.error() != std::errc::not_enough_memory) wrong("no server: " + r.error().message()); // then once more, see below
    });
    for (const auto end = Clock::now() + 10s; app_.port() == 0 && Clock::now() < end;) std::this_thread::sleep_for(1ms);
  }
  Server(const Server &) = delete;
  Server &operator=(const Server &) = delete;
  ~Server() {
    app_.stop();
    thread_.join();
  }
  [[nodiscard]] uint16_t port() { return static_cast<uint16_t>(app_.port()); }

private:
  App app_;
  std::thread thread_;
};

// ─── The browsers ────────────────────────────────────────────────────────────

struct Page {
  int status = 0; ///< 0: no answer.
  std::string body, location;
};
using Cookies = std::map<std::string, std::string>;

Task<Page> get(std::string url, Cookies &cookies) {
  std::string sent;
  for (const auto &[name, value] : cookies) sent += (sent.empty() ? "" : "; ") + name + '=' + value;
  auto request = fetch(url);
  request.max_redirects(0);
  if (!sent.empty()) request.header("Cookie", sent);
  const auto r = co_await request.send();
  if (!r) co_return Page{.status = 0, .body = r.error().message(), .location = {}};
  for (const auto &[name, value] : r->headers()) {
    if (name != "Set-Cookie") continue;
    const std::string c(value);
    const size_t eq = c.find('=');
    if (c.contains("Max-Age=0")) cookies.erase(c.substr(0, eq));
    else cookies[c.substr(0, eq)] = c.substr(eq + 1, c.find(';') - eq - 1);
  }
  co_return Page{.status = r->status(), .body = std::string(r->body()), .location = std::string(r->header("Location"))};
}

Task<void> browse(std::string shop, int number) {
  std::minstd_rand luck(static_cast<unsigned>(number) + 1);
  Cookies cookies;
  std::string old_state; // of a login that is over
  for (long round = 0; !g_over; ++round) {
    const std::string me = std::to_string(number) + "x" + std::to_string(round);
    const char *const kinds[] = {"error-", "no-", "junk-", "nobody-", "late-"};
    const unsigned dice = luck() % 100;
    const bool is_good = dice >= 10;
    const std::string code = (is_good ? "ok-" : kinds[dice / 2]) + me;
    const auto began = Clock::now();
    const Since since;
    const Page out = co_await get(shop + "/auth/login?return_to=%2Fhome", cookies);
    const std::string state = field(out.location, "state");
    if (out.status != 303 || state.empty()) {
      if (is_no_port(out.body) || since.is_excused()) ++g_logins.excused;
      else wrong("a login does not begin: status " + std::to_string(out.status) + ' ' + out.body);
      cookies.clear();
      co_await sleep(5);
      continue;
    }
    if (dice >= 90) { // first with what belongs to another login: that must not work, and must not end this one's right to try
      Cookies stolen = cookies;
      const Page p = co_await get(shop + "/auth/callback?code=" + code + "&state=" + url_encode(old_state.empty() ? "x" : old_state), stolen);
      if (p.status == 200) wrong("a login with the state of another one");
      ++g_forged.done;
    }
    const Page in = co_await get(shop + "/auth/callback?code=" + code + "&state=" + url_encode(state), cookies);
    old_state = state;
    const auto took = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - began);
    if (in.status == 200 && (!is_good || in.body != "u" + me)) wrong("code " + code + " has logged in " + in.body);
    if (in.status != 200) {
      if (!is_good && in.status == 401) ++g_refused.done;
      else if (is_no_port(in.body) || since.is_excused()) ++g_logins.excused;
      else if (took > 900ms) ++g_logins.late; // the computer was busy, or asleep
      else wrong("no login for " + code + ": status " + std::to_string(in.status) + ' ' + in.body);
      cookies.clear();
      co_await sleep(2);
      continue;
    }
    ++g_logins.done;
    g_logins.us += took.count();
    for (int i = 0; i < 5; ++i) {
      const Since then;
      const Page p = co_await get(shop + "/my/name", cookies);
      if (p.status == 200 && p.body == "u" + me) ++g_sessions.done;
      else if (p.status != 200 && (is_no_port(p.body) || then.is_excused())) ++g_sessions.excused;
      else wrong("the session of u" + me + ": status " + std::to_string(p.status) + ' ' + p.body);
    }
    Cookies changed = cookies;
    for (auto &[name, value] : changed) {
      char &c = value[luck() % (value.size() - 1)]; // the last one has bits that mean nothing
      c = c == 'A' ? 'B' : 'A';
    }
    if (changed.empty()) wrong("a login without a cookie");
    if ((co_await get(shop + "/my/name", changed)).status == 200) wrong("a changed session");
    ++g_forged.done;
    const Since last;
    const Page bye = co_await get(shop + "/out", cookies);
    if (!cookies.empty() && !is_no_port(bye.body) && !last.is_excused()) wrong("cookies are left after the logout");
    cookies.clear();
    co_await sleep(20);
  }
}

Task<void> check_id_tokens(const IdTokens &tokens, Keys &keys, int number) {
  std::minstd_rand luck(static_cast<unsigned>(number) + 100);
  const Key forger("k0");
  for (long round = 0; !g_over; ++round) {
    const std::string me = std::to_string(number) + "y" + std::to_string(round);
    const unsigned dice = luck() % 10;
    const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    const std::string payload = R"({"iss":")" + std::string(dice == 0 ? "https://other.example" : "https://idp.example") + R"(","sub":")" + me + R"(","aud":")" +
                                (dice == 1 ? "other" : "app") + R"(","nonce":")" + me + R"(","exp":)" + std::to_string(dice == 2 ? now - 1000 : now + 600) + "}";
    std::string token = (dice == 3 ? forger : *keys.current()).sign(payload);
    if (dice == 4) { // a key that nobody has
      const std::string header = R"({"alg":"RS256","kid":"strange)" + me + "\"}";
      token = crypto::base64url_encode(std::string_view(header), false) + token.substr(token.find('.'));
    }
    const auto began = Clock::now();
    const Since since;
    const auto who = co_await tokens.check(token, dice == 5 ? "another" : me);
    if (dice <= 5) {
      if (who) wrong("an ID token of kind " + std::to_string(dice));
      ++g_forged.done;
    } else if (who) {
      if (who->provider_id != me) wrong("the ID token of " + me + " is about " + who->provider_id);
      ++g_id_tokens.done;
      g_id_tokens.us += std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - began).count();
    } else if (since.is_excused()) ++g_id_tokens.excused;
    else if (Clock::now() - began > 900ms) ++g_id_tokens.late;
    else wrong("the ID token of " + me + ": " + who.error().message() + ' ' + std::string(last_error()));
    co_await sleep(2);
  }
}

Task<void> check_tokens(Tokens &tokens, int number) {
  std::minstd_rand luck(static_cast<unsigned>(number) + 200);
  for (long round = 0; !g_over; ++round) {
    const auto began = Clock::now();
    for (int i = 0; i < 100; ++i) {
      const std::string me = std::to_string(number) + "z" + std::to_string(round * 100 + i);
      const Since since;
      std::string t = tokens.issue({.sub = me, .provider = "p", .email = "a@b", .name = {}, .id = {}});
      const auto c = tokens.verify(t);
      if (c ? c->subject != me : !since.is_excused()) wrong("the token of " + me);
      char &x = t[luck() % (t.size() - 1)];
      x = x == 'A' ? 'B' : 'A';
      if (tokens.verify(t)) wrong("a changed token");
    }
    g_tokens.done += 100;
    g_tokens.us += std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - began).count();
    co_await sleep(10);
  }
}

/// Again, if there was no memory for it.
Task<void> again(std::function<Task<void>()> what) {
  ++g_running;
  while (!g_over) {
    const Since since;
    try {
      co_await what();
    } catch (const std::bad_alloc &) {
      if (!since.is_excused()) wrong("no memory");
    } catch (const std::exception &e) {
      wrong(e.what());
    }
    if (!g_over) co_await sleep(5);
  }
  --g_running;
}

size_t heap() {
#ifdef __APPLE__
  malloc_statistics_t s{};
  malloc_zone_statistics(nullptr, &s);
  return s.size_in_use;
#else
  return mallinfo2().uordblks;
#endif
}
int files() {
  int n = 0;
  for (int fd = 0; fd < 4096; ++fd) n += ::fcntl(fd, F_GETFD) != -1 ? 1 : 0;
  return n;
}

} // namespace

int main(int argc, char **argv) {
  const auto length = std::chrono::seconds(argc > 1 ? std::atoi(argv[1]) : 60);
  const int failures = argc > 2 ? std::atoi(argv[2]) : 0;
  const std::string secret(32, 's');

  Keys keys;
  const auto provides = [&keys](App &app) {
    app.post("/token", give_token);
    app.get("/user", give_user);
    app.get("/keys", [&keys](const Request &, Response &r) {
      const std::string all = keys.published();
      const std::scoped_lock lock(keys.mutex);
      if (++keys.asked % 5 == 3) r.status(500);
      else r.body(all);
    });
  };
  auto provider = std::make_unique<Server>(provides);
  const uint16_t port = provider->port();
  const std::string idp = "http://127.0.0.1:" + std::to_string(port);

  auto about = oauth::oidc("fake", "", "", "");
  about.authorize_url = idp + "/authorize";
  about.token_url = idp + "/token";
  about.user_url = idp + "/user";
  const oauth::LoginOptions limits{.timeout = 1000ms, .ca_file = {}};
  const auto login = oauth::Login::create(about, {.client_id = "id", .client_secret = "secret", .redirect_uri = "http://localhost/auth/callback"}, secret, limits);
  const auto id_tokens = IdTokens::create({.name = "fake", .issuers = {"https://idp.example"}, .keys_url = idp + "/keys", .audiences = {"web", "app"}}, limits);
  const auto tokens = std::make_shared<Tokens>(Tokens::create(secret).value());
  if (!login || !id_tokens) return 2;

  auto shop = std::make_unique<Server>([&](App &app) {
    login->mount(app, "/auth", [tokens](Result<oauth::LoggedIn> who, const Request &, Response &r) -> Task<void> {
      if (who) {
        if (who->return_to != "/home") wrong("return_to is " + who->return_to);
        begin_session(r, *tokens, {.sub = who->user.provider_id, .provider = "fake", .email = who->user.email, .name = {}, .id = {}}, {.secure = false});
        r.body(who->user.provider_id);
      } else r.status(401).body(who.error().message());
      co_return;
    });
    app.use("/my", session_auth(tokens, {.secure = false}));
    app.get("/my/name", [](const Request &q, Response &r) { r.body(std::string(q.attribute("X-Auth-Sub"))); });
    app.get("/out", [](const Request &, Response &r) { end_session(r, {.secure = false}); });
  });
  const std::string at = "http://127.0.0.1:" + std::to_string(shop->port());

  Dispatcher d(2);
  std::thread thread([&d] { d.run(); });
  for (int i = 0; i < 8; ++i) d.spawn(again([&at, i] { return browse(at, i); }));
  for (int i = 0; i < 4; ++i) d.spawn(again([&, i] { return check_id_tokens(*id_tokens, keys, i); }));
  for (int i = 0; i < 2; ++i) d.spawn(again([&tokens, i] { return check_tokens(*tokens, i); }));

  if (failures > 0) set_unhandled_exception_handler([](const std::exception_ptr & /*e*/) {});
  std::thread failing([failures] {
    std::minstd_rand random(static_cast<unsigned>(getpid()));
    std::this_thread::sleep_for(500ms);
    while (failures > 0 && !g_over) {
      std::this_thread::sleep_for(std::chrono::microseconds(1 + random() % (2'000'000U / static_cast<unsigned>(failures))));
      g_until_one_fails = static_cast<long>(random() % 50);
    }
    g_until_one_fails = -1;
  });

  struct Look {
    size_t heap;
    int files;
  };
  std::vector<Look> looks;
  looks.reserve(static_cast<size_t>(length / 1s) / 3 + 100);
  Count *const all[] = {&g_logins, &g_refused, &g_sessions, &g_id_tokens, &g_forged, &g_tokens};
  std::vector<std::pair<long, long>> before(std::size(all));
  const auto start = Clock::now();
  const auto step = std::min<std::chrono::milliseconds>(60s, length / 20);
  auto next_away = start + 20s;
  auto next_key = start + 5s;
  auto next_look = start + step;
  bool key_is_out = false;
  int number = 0;
  /// For what this thread does itself: until there is memory for it.
  const auto surely = [](const auto &f) {
    for (;;) try {
        return f();
      } catch (const std::bad_alloc &) { // NOLINT(bugprone-empty-catch)
      }
  };
  while (Clock::now() - start < length) {
    std::this_thread::sleep_for(50ms);
    const auto now = Clock::now();
    if (now >= next_away) { // with whatever is under way
      ++g_away;
      surely([&] { provider.reset(); });
      std::this_thread::sleep_for(300ms);
      while (!provider || provider->port() == 0) surely([&] { provider = nullptr; provider = std::make_unique<Server>(provides, port); });
      std::this_thread::sleep_for(100ms); // connections of the old one
      ++g_away;
      next_away = Clock::now() + 60s;
    }
    if (now >= next_key) { // first it is only published. Those who check ask every 30 s at most, and may fail once
      auto key = key_is_out ? nullptr : surely([&] { return std::make_shared<const Key>("k" + std::to_string(++number)); });
      const std::scoped_lock lock(keys.mutex);
      if (key_is_out) keys.now = std::exchange(keys.next, nullptr);
      else keys.next = std::move(key);
      key_is_out = !key_is_out;
      next_key = now + (key_is_out ? 100s : 20s);
    }
    if (now < next_look) continue;
    next_look += step;
    looks.push_back({heap(), files()});
    std::printf("%6lld s  heap %.2f MB  files %d  no memory %ld  no port %ld ", static_cast<long long>(std::chrono::duration_cast<std::chrono::seconds>(now - start).count()),
                static_cast<double>(looks.back().heap) / 1e6, looks.back().files, g_have_failed.load(), g_no_port.load());
    for (size_t i = 0; i < std::size(all); ++i) {
      const long n = all[i]->done;
      const long us = all[i]->us;
      std::printf(" | %s %ld", all[i]->name, n);
      if (all[i]->excused + all[i]->late > 0) std::printf(" excused %ld late %ld", all[i]->excused.load(), all[i]->late.load());
      if (n > before[i].first && us > before[i].second) std::printf(" %.0f us", static_cast<double>(us - before[i].second) / static_cast<double>(n - before[i].first));
      if (n == before[i].first) { // nothing at all in this time: somebody waits for ever
        ++g_wrong;
        std::printf(" STANDS STILL");
      }
      before[i] = {n, us};
    }
    std::printf("\n");
    std::fflush(stdout);
  }
  g_over = true;
  failing.join();
  for (const auto end = Clock::now() + 60s; g_running > 0;) {
    std::this_thread::sleep_for(10ms);
    if (Clock::now() < end) continue;
    std::printf("WRONG: %d do not come to an end\n", g_running.load());
    std::_Exit(1);
  }
  if (d.drain(10s) != 0) wrong("coroutines are left");
  thread.join();
  shop.reset();
  provider.reset();

  // The middle of the second quarter against that of the last one: a single look may meet a moment with more.
  const size_t n = looks.size() / 4;
  bool grows = false;
  if (n > 0) {
    const auto middle = [&](size_t from, auto of) {
      std::vector<std::remove_cvref_t<decltype(looks[from].*of)>> all;
      for (size_t i = from; i < from + n; ++i) all.push_back(looks[i].*of);
      std::ranges::nth_element(all, all.begin() + static_cast<std::ptrdiff_t>(n / 2));
      return all[n / 2];
    };
    const auto h1 = middle(n, &Look::heap);
    const auto h2 = middle(looks.size() - n, &Look::heap);
    const auto f1 = middle(n, &Look::files);
    const auto f2 = middle(looks.size() - n, &Look::files);
    grows = h2 > h1 + 500'000 || f2 > f1 + 8;
    std::printf("heap %.2f -> %.2f MB, files %d -> %d%s\n", static_cast<double>(h1) / 1e6, static_cast<double>(h2) / 1e6, f1, f2, grows ? ": IT GROWS" : "");
  }
  std::printf("wrong %ld\n", g_wrong.load());
  return g_wrong != 0 || grows ? 1 : 0;
}
