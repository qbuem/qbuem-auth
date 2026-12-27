// Whole logins: a browser, a server with this library, and a provider that does what each test wants.
#include <qbuem/auth/id_tokens.hpp>
#include <qbuem/auth/oauth.hpp>
#include <qbuem/auth/session.hpp>
#include <qbuem/auth/tokens.hpp>

#include "detail/readers.hpp"
#include "no_memory.hpp"

#include <qbuem/core/awaiters.hpp>
#include <qbuem/core/dispatcher.hpp>
#include <qbuem/http/fetch.hpp>
#include <qbuem/net/tcp_listener.hpp>
#include <qbuem/qbuem_stack.hpp>
#include <qbuem/url.hpp>

#include <gtest/gtest.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <filesystem>
#include <future>
#include <map>
#include <mutex>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace {

using namespace qbuem;
using namespace qbuem::auth;
using namespace std::chrono_literals;

const std::string kSecret(32, 's');
using Texts = std::map<std::string, std::string>;

ReactorKind kind() {
  const char *wanted = std::getenv("QBUEM_TEST_REACTOR");
  if (wanted == nullptr) return ReactorKind::Default;
  const auto k = std::string_view(wanted) == "io_uring" ? ReactorKind::IoUring : ReactorKind::Default;
  EXPECT_EQ(make_reactor(k)->name(), wanted);
  return k;
}

/// An App in the background.
class Server {
public:
  Server() : app(2, kind()) { app.set_signal_handling(false); }
  Server(const Server &) = delete;
  Server &operator=(const Server &) = delete;
  ~Server() { stop(); }
  void stop() {
    if (!thread_.joinable()) return;
    app.stop(); // waits for handlers that are slow
    thread_.join();
  }
  void start(bool six = false) {
    thread_ = std::thread([this, six] { EXPECT_TRUE(app.listen(0, six)); });
    while (app.port() == 0) std::this_thread::sleep_for(1ms);
    base = (six ? "http://[::1]:" : "http://127.0.0.1:") + std::to_string(app.port());
  }
  App app;
  std::string base;

private:
  std::thread thread_;
};

/// What it says to each path. Remembers what it was asked.
class Provider {
public:
  struct Answer {
    int status = 200;
    std::string body;
    std::string location;
  };
  explicit Provider(bool six = false) {
    const auto handler = [this](const Request &q, Response &r) -> Task<void> { return answer(this, q, r); };
    for (const char *path : {"/token", "/user", "/emails", "/keys", "/elsewhere"}) {
      server.app.get(path, handler);
      server.app.post(path, handler);
    }
    server.start(six);
    set("/token", {.body = R"({"access_token":"the-token","token_type":"Bearer","expires_in":3600,"scope":"email"})", .location = {}});
    set("/user", {.body = R"({"sub":"g-1","email":"ada@example.com","email_verified":true,"name":"\uc5d0\uc774\ub2e4 \"A\"","picture":"https://x/y"})", .location = {}});
  }
  Provider(const Provider &) = delete;
  Provider &operator=(const Provider &) = delete;
  ~Provider() { server.stop(); } // before what the handlers use
  void set(const std::string &path, Answer a) {
    const std::scoped_lock lock(mutex_);
    answers_[path] = std::move(a);
  }
  void body(const std::string &path, std::string b, int status = 200) { set(path, {.status = status, .body = std::move(b), .location = {}}); }
  /// The last request to it: its body, or the field Authorization.
  std::string asked(const std::string &path) {
    const std::scoped_lock lock(mutex_);
    return asked_[path];
  }
  int count(const std::string &path) {
    const std::scoped_lock lock(mutex_);
    return counts_[path];
  }
  std::atomic<int> delay_ms = 0;
  Server server;

private:
  static Task<void> answer(Provider *p, const Request &q, Response &r) {
    if (const int ms = p->delay_ms; ms > 0) co_await sleep(ms);
    const std::scoped_lock lock(p->mutex_);
    const std::string path(q.path());
    ++p->counts_[path];
    p->asked_[path] = q.method() == Method::Post ? std::string(q.body()) : std::string(q.header("Authorization"));
    const Answer &a = p->answers_[path];
    r.status(a.status).body(std::string(a.body));
    if (!a.location.empty()) r.header("Location", a.location);
  }
  std::mutex mutex_;
  std::map<std::string, Answer> answers_;
  Texts asked_;
  std::map<std::string, int> counts_;
};

struct Page {
  int status = 0;
  std::string body;
  std::string location;
  std::vector<std::string> cookies;
};

/// Does something on a reactor of its own, to the end.
template <typename T>
T wait_for(std::function<Task<T>()> f) {
  Dispatcher d(1, kind());
  std::thread thread([&d] { d.run(); });
  std::promise<T> done;
  auto result = done.get_future();
  d.spawn([](std::function<Task<T>()> *g, std::promise<T> *p) -> Task<void> { p->set_value(co_await (*g)()); }(&f, &done));
  if (result.wait_for(60s) != std::future_status::ready) {
    ADD_FAILURE() << "still running";
    std::_Exit(3);
  }
  d.stop();
  thread.join();
  return result.get();
}

/// Keeps cookies, as a browser does.
class Browser {
public:
  Page get(const std::string &url) {
    std::string sent;
    for (const auto &[name, value] : cookies) sent += (sent.empty() ? "" : "; ") + name + '=' + value;
    Page page = wait_for<Page>([&url, &sent]() -> Task<Page> { return ask(url, sent); });
    for (const std::string &c : page.cookies) {
      const size_t eq = c.find('=');
      const std::string value = c.substr(eq + 1, c.find(';') - eq - 1);
      if (c.contains("Max-Age=0")) cookies.erase(c.substr(0, eq));
      else cookies[c.substr(0, eq)] = value;
    }
    return page;
  }
  Texts cookies;

private:
  static Task<Page> ask(std::string url, std::string cookies) {
    auto request = fetch(url);
    request.max_redirects(0);
    if (!cookies.empty()) request.header("Cookie", cookies);
    const auto r = co_await request.send();
    Page p;
    if (!r) {
      ADD_FAILURE() << url << ": " << r.error().message();
      co_return p;
    }
    p.status = r->status();
    p.body = r->body();
    p.location = r->header("Location");
    for (const auto &[name, value] : r->headers())
      if (name == "Set-Cookie") p.cookies.emplace_back(value);
    co_return p;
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

/// A server whose users can log in with the provider.
class Shop {
public:
  explicit Shop(Provider &p, oauth::Provider kind = {}, oauth::LoginOptions options = {}, std::string secret = kSecret, bool six = false) {
    if (kind.name.empty()) kind = oauth::oidc("fake", "", "", "");
    kind.authorize_url = p.server.base + "/authorize";
    kind.token_url = p.server.base + "/token";
    kind.user_url = p.server.base + "/user";
    if (!kind.emails_url.empty()) kind.emails_url = p.server.base + "/emails";
    name = kind.name;
    auto made = oauth::Login::create(kind, {.client_id = "id &1", .client_secret = "se=cret", .redirect_uri = "http://localhost/auth/callback"}, secret, options);
    if (!made) {
      ADD_FAILURE() << made.error().message() << ' ' << last_error();
      std::_Exit(3);
    }
    made->mount(server.app, "/auth", [this](Result<oauth::LoggedIn> who, const Request &, Response &res) -> Task<void> { return then(this, std::move(who), res); });
    server.start(six);
  }
  Shop(const Shop &) = delete;
  Shop &operator=(const Shop &) = delete;
  ~Shop() { server.stop(); }
  /// To the provider and back. `change` may do something to the way back.
  Page log_in(Browser &b, const std::string &query = "", const std::function<void(std::string &)> &change = {}) {
    const Page out = b.get(server.base + "/auth/login" + query);
    EXPECT_EQ(out.status, 303);
    sent_to = out.location;
    std::string back = "/auth/callback?code=the%26code&state=" + url_encode(field(out.location, "state"));
    if (change) change(back);
    return b.get(server.base + back);
  }
  std::error_code error() {
    const std::scoped_lock lock(mutex_);
    return error_;
  }
  oauth::LoggedIn who() {
    const std::scoped_lock lock(mutex_);
    return who_;
  }
  std::string said() {
    const std::scoped_lock lock(mutex_);
    return said_;
  }
  Server server;
  std::string name;
  std::string sent_to;

private:
  static Task<void> then(Shop *s, Result<oauth::LoggedIn> who, Response &res) {
    const std::scoped_lock lock(s->mutex_);
    s->error_ = who ? std::error_code{} : who.error();
    s->said_ = last_error();
    s->who_ = who ? *who : oauth::LoggedIn{};
    if (who) res.status(200).body(who->user.provider_id);
    else res.status(401);
    co_return;
  }
  std::mutex mutex_;
  std::error_code error_;
  std::string said_;
  oauth::LoggedIn who_;
};

TEST(Login, FromTheBeginningToTheEnd) {
  Provider p;
  Shop shop(p);
  Browser b;
  const Page page = shop.log_in(b, "?return_to=%2Forders%2F7%3Fa%3Db");
  ASSERT_EQ(page.status, 200) << shop.error().message() << shop.said();
  const auto who = shop.who();
  EXPECT_EQ(who.user.provider, "fake");
  EXPECT_EQ(who.user.provider_id, "g-1");
  EXPECT_EQ(who.user.email, "ada@example.com");
  EXPECT_TRUE(who.user.email_verified);
  EXPECT_EQ(who.user.name, "에이다 \"A\"");
  EXPECT_EQ(who.user.avatar_url, "https://x/y");
  EXPECT_EQ(who.return_to, "/orders/7?a=b");
  EXPECT_EQ(who.tokens.access_token, "the-token");
  EXPECT_EQ(who.tokens.expires_in, 3600);
  EXPECT_TRUE(b.cookies.empty()); // it is used up

  EXPECT_EQ(field(shop.sent_to, "client_id"), "id &1");
  EXPECT_EQ(field(shop.sent_to, "response_type"), "code");
  EXPECT_EQ(field(shop.sent_to, "scope"), "openid email profile");
  EXPECT_FALSE(shop.sent_to.contains("cret"));
  const std::string form = p.asked("/token");
  EXPECT_EQ(field(form, "grant_type"), "authorization_code");
  EXPECT_EQ(field(form, "code"), "the&code");
  EXPECT_EQ(field(form, "client_secret"), "se=cret");
  EXPECT_EQ(field(form, "redirect_uri"), "http://localhost/auth/callback");
  EXPECT_EQ(p.asked("/user"), "Bearer the-token");
  // PKCE: what was sent first is the hash of what is sent now.
  const std::string verifier = field(form, "code_verifier");
  EXPECT_EQ(verifier.size(), 43U);
  const auto hash = crypto::sha256(std::string_view(verifier));
  EXPECT_EQ(field(shop.sent_to, "code_challenge"), crypto::base64url_encode(std::span<const uint8_t>(hash), false));
  EXPECT_EQ(field(shop.sent_to, "code_challenge_method"), "S256");
}

bool has_ipv6() { return TcpListener::bind(*SocketAddr::from_ipv6("::1", 0)).has_value(); }

TEST(Login, OverIpv6) {
  if (!has_ipv6()) GTEST_SKIP() << "no IPv6 here";
  Provider p(true);
  Shop shop(p, {}, {}, kSecret, true);
  Browser b;
  EXPECT_EQ(shop.log_in(b).status, 200) << shop.error().message() << shop.said();
  EXPECT_EQ(shop.who().user.provider_id, "g-1");
}

TEST(Login, OnlyTheBrowserThatHasBegun) {
  Provider p;
  Shop shop(p);
  Browser mallory;
  std::string way_back;
  (void)shop.log_in(mallory, "", [&](std::string &back) {
    way_back = back;
    back = "/auth/callback";
  });
  Browser ada; // is made to open the way back of somebody else
  EXPECT_EQ(ada.get(shop.server.base + way_back).status, 401);
  EXPECT_EQ(shop.error(), AuthError::InvalidState);
  // Also if she has begun one herself.
  (void)ada.get(shop.server.base + "/auth/login");
  EXPECT_EQ(ada.get(shop.server.base + way_back).status, 401);
  EXPECT_EQ(shop.error(), AuthError::InvalidState);
  EXPECT_EQ(p.count("/token"), 0); // nothing was asked
  EXPECT_EQ(mallory.get(shop.server.base + way_back).status, 200);
  EXPECT_EQ(mallory.get(shop.server.base + way_back).status, 401); // not twice
}

TEST(Login, NothingInTheWayBackMayBeChanged) {
  Provider p;
  Shop shop(p);
  for (const char *bad : {"/auth/callback", "/auth/callback?code=x", "/auth/callback?code=x&state=", "/auth/callback?code=x&state=short", "/auth/callback?code=x&state=aaaaaaaa%0d%0aSet-Cookie:x",
                          "/auth/callback?code=x&state=aaaaaaaa;b=c", "/auth/callback?error=access_denied"}) {
    Browser b;
    EXPECT_EQ(shop.log_in(b, "", [&](std::string &back) { back = bad; }).status, 401) << bad;
    EXPECT_EQ(shop.error(), AuthError::InvalidState) << bad;
  }
  Browser b;
  EXPECT_EQ(shop.log_in(b, "", [](std::string &back) { back.back() = back.back() == 'A' ? 'B' : 'A'; }).status, 401);
  EXPECT_EQ(shop.error(), AuthError::InvalidState);
  EXPECT_EQ(shop.log_in(b, "", [&b](std::string &) {
    for (auto &[name, value] : b.cookies) value[20] = value[20] == 'A' ? 'B' : 'A';
  }).status, 401);
  EXPECT_EQ(shop.error(), AuthError::InvalidState);
  EXPECT_EQ(p.count("/token"), 0);
}

TEST(Login, OfAnotherServerOrProvider) {
  Provider p;
  Shop one(p);
  Shop same(p);
  Shop stranger(p, {}, {}, std::string(32, 'x'));
  Shop other(p, oauth::oidc("other", "", "", ""));
  std::string way_back;
  Browser b;
  (void)one.log_in(b, "", [&](std::string &back) {
    way_back = back;
    back = "/auth/callback";
  });
  EXPECT_EQ(b.get(stranger.server.base + way_back).status, 401);
  Browser renamed;
  for (const auto &[name, value] : b.cookies) renamed.cookies["login_other_" + name.substr(name.size() - 8)] = value;
  EXPECT_EQ(renamed.get(other.server.base + way_back).status, 401);
  EXPECT_EQ(other.error(), AuthError::InvalidState);
  EXPECT_EQ(b.get(same.server.base + way_back).status, 200); // nothing is kept in the server
}

TEST(Login, TwoTabs) {
  Provider p;
  Shop shop(p);
  Browser b;
  std::vector<std::string> ways;
  for (int i = 0; i < 2; ++i) ways.push_back("/auth/callback?code=x&state=" + url_encode(field(b.get(shop.server.base + "/auth/login").location, "state")));
  EXPECT_EQ(b.cookies.size(), 2U);
  EXPECT_EQ(b.get(shop.server.base + ways[0]).status, 200);
  EXPECT_EQ(b.get(shop.server.base + ways[1]).status, 200);
}

TEST(Login, TheUserSaysNo) {
  Provider p;
  Shop shop(p);
  Browser b;
  EXPECT_EQ(shop.log_in(b, "", [](std::string &back) { back = back.replace(back.find("code=the%26code"), 15, "error=access_denied"); }).status, 401);
  EXPECT_EQ(shop.error(), AuthError::Denied);
  EXPECT_EQ(shop.said(), "access_denied");
  EXPECT_TRUE(b.cookies.empty());
}

TEST(Login, LeadsOnlyToThisServer) {
  Provider p;
  Shop shop(p);
  for (const char *bad : {"https://evil.example", "//evil.example", "/\\evil.example", "/%09/evil.example", "javascript:x", "evil", "/a%0d%0aX:y"}) {
    Browser b;
    EXPECT_EQ(shop.log_in(b, "?return_to=" + url_encode(url_decode(bad))).status, 200);
    EXPECT_EQ(shop.who().return_to, "") << bad;
  }
}

TEST(Login, TheProviderRefuses) {
  Provider p;
  Shop shop(p);
  Browser b;
  p.body("/token", R"({"error":"invalid_grant","error_description":"Bad\r\ncode"})", 400);
  EXPECT_EQ(shop.log_in(b).status, 401);
  EXPECT_EQ(shop.error(), AuthError::Refused);
  EXPECT_EQ(shop.said(), "status 400, invalid_grant, Bad  code");
  p.body("/token", R"({"error":"bad_verification_code"})"); // GitHub: 200
  EXPECT_EQ(shop.log_in(b).status, 401);
  EXPECT_EQ(shop.error(), AuthError::Refused);
  EXPECT_EQ(p.count("/user"), 0);
}

TEST(Login, TheProviderSendsNonsense) {
  Provider p;
  Shop shop(p);
  Browser b;
  for (const char *bad : {"", "null", "[]", "<html>", R"({"access_token":"a b"})", R"({"access_token":"a\r\nX: y"})", R"({"access_token":["x"]})", R"({"access_token":"x")", R"({"x":"\"access_token\":\"y\""})"}) {
    p.body("/token", bad);
    EXPECT_EQ(shop.log_in(b).status, 401) << bad;
    EXPECT_EQ(shop.error(), AuthError::Refused) << bad;
  }
  p.body("/token", R"({"access_token":"t"})", 503);
  EXPECT_EQ(shop.log_in(b).status, 401);
  EXPECT_EQ(shop.error(), AuthError::BadResponse);
  p.body("/token", R"({"access_token":"t"})");
  for (const char *bad : {"", "{}", R"({"sub":""})", R"({"sub":null})", R"({"nested":{"sub":"1"}})", R"({"sub":"1")"}) {
    p.body("/user", bad);
    EXPECT_EQ(shop.log_in(b).status, 401) << bad;
    EXPECT_EQ(shop.error(), AuthError::BadResponse) << bad;
  }
  p.body("/user", R"({"sub":"1"})", 401);
  EXPECT_EQ(shop.log_in(b).status, 401);
  EXPECT_EQ(shop.error(), AuthError::BadResponse);
}

TEST(Login, DoesNotFollowARedirectWithTheSecret) {
  Provider p;
  Shop shop(p);
  Browser b;
  p.set("/token", {.status = 307, .body = "{}", .location = p.server.base + "/elsewhere"});
  EXPECT_EQ(shop.log_in(b).status, 401);
  EXPECT_EQ(p.count("/elsewhere"), 0);
}

TEST(Login, TheProviderIsSlowOrGone) {
  auto p = std::make_unique<Provider>();
  Shop shop(*p, {}, {.timeout = 200ms, .ca_file = {}});
  Browser b;
  p->delay_ms = 1000;
  const auto start = std::chrono::steady_clock::now();
  EXPECT_EQ(shop.log_in(b).status, 401);
  EXPECT_EQ(shop.error(), std::errc::timed_out);
  EXPECT_LT(std::chrono::steady_clock::now() - start, 900ms);
  p.reset();
  EXPECT_EQ(shop.log_in(b).status, 401);
  EXPECT_TRUE(shop.error());
}

TEST(Login, GitHubHasTheAddressElsewhere) {
  Provider p;
  Shop shop(p, oauth::github());
  Browser b;
  p.body("/user", R"({"id":583231,"login":"octocat","name":null,"email":null,"avatar_url":"https://x"})");
  p.body("/emails", R"([{"email":"old@x","primary":false,"verified":true},{"primary":true,"email":"cat@x","verified":true}])");
  EXPECT_EQ(shop.log_in(b).status, 200);
  EXPECT_EQ(shop.who().user.provider_id, "583231");
  EXPECT_EQ(shop.who().user.name, "octocat");
  EXPECT_EQ(shop.who().user.email, "cat@x");
  EXPECT_TRUE(shop.who().user.email_verified);
  p.body("/emails", R"({"message":"Not Found"})", 404); // not allowed: a login all the same
  EXPECT_EQ(shop.log_in(b).status, 200);
  EXPECT_EQ(shop.who().user.email, "");
  EXPECT_FALSE(shop.who().user.email_verified);
}

TEST(Login, ManyAtOnce) {
  Provider p;
  Shop shop(p);
  std::vector<std::thread> all;
  std::atomic<int> good = 0;
  for (int i = 0; i < 6; ++i)
    all.emplace_back([&] {
      for (int k = 0; k < 8; ++k) {
        Browser b;
        const Page out = b.get(shop.server.base + "/auth/login");
        good += b.get(shop.server.base + "/auth/callback?code=x&state=" + url_encode(field(out.location, "state"))).status == 200 ? 1 : 0;
      }
    });
  for (auto &t : all) t.join();
  EXPECT_EQ(good, 48);
}

/// A provider behind TLS, with a certificate that it has signed itself. One request for each connection.
class SecureProvider {
public:
  SecureProvider() : key_(EVP_EC_gen("P-256")), x509_(X509_new()), ctx_(SSL_CTX_new(TLS_server_method())) {
    X509_set_version(x509_, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509_), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509_), -7200);
    X509_gmtime_adj(X509_getm_notAfter(x509_), 7200);
    X509_set_pubkey(x509_, key_);
    X509_NAME *name = X509_NAME_new();
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>("provider"), -1, -1, 0);
    X509_set_subject_name(x509_, name);
    X509_set_issuer_name(x509_, name);
    X509_NAME_free(name);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, "IP:127.0.0.1");
    X509_add_ext(x509_, e, -1);
    X509_EXTENSION_free(e);
    X509_sign(x509_, key_, EVP_sha256());
    SSL_CTX_use_certificate(ctx_, x509_);
    SSL_CTX_use_PrivateKey(ctx_, key_);
    ca_file = (std::filesystem::temp_directory_path() / ("qbuem_auth_ca_" + std::to_string(::getpid()) + ".pem")).string();
    FILE *f = std::fopen(ca_file.c_str(), "w");
    PEM_write_X509(f, x509_);
    std::fclose(f);

    listener_ = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    EXPECT_EQ(::bind(listener_, reinterpret_cast<sockaddr *>(&a), sizeof(a)), 0);
    EXPECT_EQ(::listen(listener_, 8), 0);
    socklen_t size = sizeof(a);
    (void)::getsockname(listener_, reinterpret_cast<sockaddr *>(&a), &size);
    base = "https://127.0.0.1:" + std::to_string(ntohs(a.sin_port));
    thread_ = std::thread([this] { serve(); });
  }
  SecureProvider(const SecureProvider &) = delete;
  SecureProvider &operator=(const SecureProvider &) = delete;
  ~SecureProvider() {
    ::shutdown(listener_, SHUT_RDWR);
    ::close(listener_);
    thread_.join();
    SSL_CTX_free(ctx_);
    X509_free(x509_);
    EVP_PKEY_free(key_);
    std::filesystem::remove(ca_file);
  }
  std::string base;
  std::string ca_file;
  std::atomic<int> requests = 0;

private:
  void serve() {
    while (true) {
      const int fd = ::accept(listener_, nullptr, nullptr);
      if (fd < 0) return;
      const timeval limit{.tv_sec = 5, .tv_usec = 0};
      ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
      SSL *ssl = SSL_new(ctx_);
      SSL_set_fd(ssl, fd);
      std::string in;
      std::array<char, 4096> b{};
      if (SSL_accept(ssl) == 1) {
        for (int n = 0; !in.contains("\r\n\r\n") && (n = SSL_read(ssl, b.data(), b.size())) > 0;) in.append(b.data(), static_cast<size_t>(n));
        if (!in.empty()) {
          ++requests;
          const std::string body = in.starts_with("POST /token ") ? R"({"access_token":"t"})" : R"({"sub":"secure"})";
          const std::string out = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
          SSL_write(ssl, out.data(), static_cast<int>(out.size()));
          SSL_shutdown(ssl);
        }
      }
      SSL_free(ssl);
      ::close(fd);
    }
  }
  EVP_PKEY *key_;
  X509 *x509_;
  SSL_CTX *ctx_;
  int listener_ = -1;
  std::thread thread_;
};

TEST(Login, SecretsGoOnlyToWhomTheCertificateBelongs) {
  SecureProvider p;
  const auto log_in = [&](const std::string &ca_file) {
    const auto login = oauth::Login::create(oauth::oidc("fake", p.base + "/authorize", p.base + "/token", p.base + "/user"),
                                            {.client_id = "a", .client_secret = "b", .redirect_uri = "http://localhost/cb"}, kSecret, {.ca_file = ca_file});
    EXPECT_TRUE(login);
    Server s;
    s.app.get("/login", [&login](const Request &, Response &res) { login->begin(res); });
    s.app.get("/cb", [&login](const Request &req, Response &res) -> Task<void> {
      return [](const oauth::Login *l, const Request &q, Response &r) -> Task<void> {
        const auto who = co_await l->finish(q, r);
        r.body(who ? who->user.provider_id : "no: " + who.error().message());
      }(&*login, req, res);
    });
    s.start();
    Browser b;
    const Page out = b.get(s.base + "/login");
    return b.get(s.base + "/cb?code=x&state=" + url_encode(field(out.location, "state"))).body;
  };
  EXPECT_EQ(log_in(p.ca_file), "secure");
  EXPECT_EQ(p.requests, 2);
  const std::string body = log_in(""); // the CAs of the system do not know it
  EXPECT_TRUE(body.starts_with("no: ")) << body;
  EXPECT_EQ(p.requests, 2); // nothing was sent
}

TEST(Login, WhatCannotBe) {
  const oauth::Client good{.client_id = "a", .client_secret = "b", .redirect_uri = "https://shop.example.com/cb"};
  const auto error = [&](oauth::Provider p, oauth::Client c, const std::string &secret = kSecret) {
    const auto made = oauth::Login::create(std::move(p), std::move(c), secret);
    return made ? std::error_code{} : made.error();
  };
  EXPECT_FALSE(error(oauth::google(), good));
  EXPECT_FALSE(error(oauth::google(), {.client_id = "a", .client_secret = "", .redirect_uri = "http://localhost:8080/cb"}));
  EXPECT_EQ(error(oauth::google(), good, "short"), std::errc::invalid_argument);
  EXPECT_EQ(error(oauth::google(), {.client_id = "", .client_secret = "b", .redirect_uri = good.redirect_uri}), std::errc::invalid_argument);
  for (const char *url : {"", "http://shop.example.com/cb", "http://localhost.example.com/cb", "/cb", "ftp://localhost/"})
    EXPECT_EQ(error(oauth::google(), {.client_id = "a", .client_secret = "b", .redirect_uri = url}), std::errc::invalid_argument) << url;
  EXPECT_EQ(error(oauth::oidc("x", "https://a/", "http://a.example/token", "https://a/user"), good), std::errc::invalid_argument);
  EXPECT_EQ(error(oauth::oidc("a;b", "https://a/", "https://a/", "https://a/"), good), std::errc::invalid_argument);
  EXPECT_TRUE(oauth::Login::create(oauth::google(), good, kSecret, {.ca_file = "/nowhere"}).error());
}

TEST(Login, TheCookieIsForThisHostOnly) {
  const auto login = oauth::Login::create(oauth::google(), {.client_id = "a", .client_secret = "b", .redirect_uri = "https://shop.example.com/cb"}, kSecret);
  ASSERT_TRUE(login);
  Response res;
  login->begin(res, "/x");
  const std::string cookie(res.get_header("Set-Cookie"));
  EXPECT_TRUE(cookie.starts_with("__Host-login_google_")) << cookie;
  for (const char *part : {"Path=/", "Secure", "HttpOnly", "SameSite=Lax", "Max-Age=600"}) EXPECT_TRUE(cookie.contains(part)) << part << ' ' << cookie;
  EXPECT_FALSE(cookie.contains("Domain"));
}

TEST(Session, FromLoginToLogout) {
  const auto tokens = std::make_shared<Tokens>(Tokens::create(kSecret).value());
  Server s;
  s.app.get("/in", [tokens](const Request &, Response &res) { begin_session(res, *tokens, {.sub = "42", .provider = "google", .email = {}, .name = {}, .id = {}}, {.secure = false}); });
  s.app.get("/out", [](const Request &, Response &res) { end_session(res, {.secure = false}); });
  s.app.use("/my", session_auth(tokens, {.secure = false}));
  s.app.get("/my/name", [](const Request &q, Response &res) { res.body(std::string(q.attribute("X-Auth-Sub")) + std::string(q.attribute("X-Auth-provider"))); });
  s.start();
  Browser b;
  EXPECT_EQ(b.get(s.base + "/my/name").status, 401);
  EXPECT_EQ(b.get(s.base + "/in").status, 200);
  const Page page = b.get(s.base + "/my/name");
  EXPECT_EQ(page.status, 200);
  EXPECT_EQ(page.body, "42google");
  b.cookies["session"] += "x";
  EXPECT_EQ(b.get(s.base + "/my/name").status, 401);
  b.cookies["session"] = tokens->issue_refresh({.sub = "42", .provider = {}, .email = {}, .name = {}, .id = {}});
  EXPECT_EQ(b.get(s.base + "/my/name").status, 401);
  EXPECT_EQ(b.get(s.base + "/in").status, 200);
  EXPECT_EQ(b.get(s.base + "/out").status, 200);
  EXPECT_TRUE(b.cookies.empty());
}

class SessionAt : public testing::TestWithParam<bool> {}; // IPv6?
INSTANTIATE_TEST_SUITE_P(Kinds, SessionAt, testing::Bool());
TEST_P(SessionAt, NotForOtherSites) {
  if (GetParam() && !has_ipv6()) GTEST_SKIP() << "no IPv6 here";
  const auto tokens = std::make_shared<Tokens>(Tokens::create(kSecret).value());
  Server s;
  s.app.use(session_auth(tokens));
  s.app.post("/pay", [](const Request &, Response &res) { res.body("paid"); });
  s.app.get("/see", [](const Request &, Response &res) { res.body("seen"); });
  s.start(GetParam());
  const std::string token = tokens->issue({.sub = "42", .provider = {}, .email = {}, .name = {}, .id = {}});
  const auto status = [&](Method m, std::vector<std::pair<std::string, std::string>> fields, bool has_cookie = true) {
    return wait_for<int>([&]() -> Task<int> {
      auto r = fetch(s.base + (m == Method::Post ? "/pay" : "/see"));
      r.method(m).header(has_cookie ? "Cookie" : "Authorization", (has_cookie ? "__Host-session=" : "Bearer ") + token);
      for (const auto &[name, value] : fields) r.header(name, value);
      const auto a = co_await r.send();
      co_return a ? a->status() : 0;
    });
  };
  const std::string here = s.base; // the origin
  EXPECT_EQ(status(Method::Post, {}), 200);
  EXPECT_EQ(status(Method::Post, {{"Sec-Fetch-Site", "same-origin"}}), 200);
  EXPECT_EQ(status(Method::Post, {{"Sec-Fetch-Site", "cross-site"}}), 403);
  EXPECT_EQ(status(Method::Post, {{"Sec-Fetch-Site", "same-site"}}), 403);
  EXPECT_EQ(status(Method::Post, {{"Origin", here}}), 200);
  EXPECT_EQ(status(Method::Post, {{"Origin", "https://evil.example"}}), 403);
  EXPECT_EQ(status(Method::Post, {{"Origin", "null"}}), 403);
  EXPECT_EQ(status(Method::Get, {{"Sec-Fetch-Site", "cross-site"}}), 200);
  // A WebSocket begins with a GET, and can do everything afterwards.
  EXPECT_EQ(status(Method::Get, {{"Upgrade", "websocket"}, {"Sec-Fetch-Site", "same-origin"}, {"Origin", here}}), 200);
  EXPECT_EQ(status(Method::Get, {{"Upgrade", "websocket"}, {"Origin", here}}), 200);
  EXPECT_EQ(status(Method::Get, {{"Upgrade", "WebSocket"}, {"Sec-Fetch-Site", "same-site"}}), 403);
  EXPECT_EQ(status(Method::Get, {{"Upgrade", "websocket"}, {"Origin", "https://evil.example"}}), 403);
  EXPECT_EQ(status(Method::Post, {{"Sec-Fetch-Site", "cross-site"}}, false), 200); // no browser sends this by itself
}

TEST(Login, FromTheEnvironment) {
  ::setenv("KAKAO_CLIENT_ID", "k", 1);
  ::setenv("OAUTH_REDIRECT_BASE", "https://shop.example.com/", 1);
  const auto c = oauth::Client::from_env("kakao");
  EXPECT_EQ(c.client_id, "k");
  EXPECT_EQ(c.client_secret, "");
  EXPECT_EQ(c.redirect_uri, "https://shop.example.com/auth/kakao/callback");
  ::unsetenv("OAUTH_REDIRECT_BASE");
  EXPECT_EQ(oauth::Client::from_env("kakao").redirect_uri, "http://localhost:8080/auth/kakao/callback");
}

TEST(Readers, WhatEachProviderSends) {
  namespace d = qbuem::auth::detail;
  UserInfo u;
  EXPECT_TRUE(d::read_kakao(R"({"id":123,"kakao_account":{"email":"a@b","is_email_valid":true,"is_email_verified":true,"profile":{"nickname":"N","profile_image_url":"P"}}})", u));
  EXPECT_EQ(u.provider_id + u.email + u.name + u.avatar_url, "123a@bNP");
  EXPECT_TRUE(u.email_verified);
  u = {};
  EXPECT_TRUE(d::read_kakao(R"({"id":123})", u)); // the user has allowed nothing
  EXPECT_EQ(u.provider_id + u.email + u.name, "123");
  u = {};
  EXPECT_TRUE(d::read_kakao(R"({"id":1,"kakao_account":{"email":"a@b","is_email_valid":false,"is_email_verified":true}})", u));
  EXPECT_FALSE(u.email_verified);
  u = {};
  EXPECT_TRUE(d::read_naver(R"({"resultcode":"00","response":{"id":"n","email":"a@b","nickname":"K","profile_image":"P"}})", u));
  EXPECT_EQ(u.provider_id + u.email + u.name + u.avatar_url, "na@bKP");
  EXPECT_FALSE(u.email_verified);
  EXPECT_FALSE(d::read_naver(R"({"resultcode":"024","response":{"id":"n"}})", u));
  u = {};
  EXPECT_TRUE(d::read_discord(R"({"id":"80","username":"nelly","global_name":null,"avatar":"a_83","email":"a@b","verified":false})", u));
  EXPECT_EQ(u.name + " " + u.avatar_url, "nelly https://cdn.discordapp.com/avatars/80/a_83.png");
  EXPECT_FALSE(u.email_verified);
  u = {};
  EXPECT_TRUE(d::read_discord(R"({"id":"80","avatar":"../x"})", u));
  EXPECT_EQ(u.avatar_url, "");
  EXPECT_FALSE(d::read_discord(R"({"id":"../80"})", u));
  u = {};
  EXPECT_TRUE(d::read_microsoft(R"({"id":"m","mail":null,"userPrincipalName":"a@b","displayName":"D"})", u));
  EXPECT_EQ(u.provider_id + u.email + u.name, "ma@bD");
  EXPECT_FALSE(u.email_verified);
  u = {};
  EXPECT_TRUE(d::read_facebook(R"({"id":"f","name":"F","picture":{"data":{"url":"U"}}})", u));
  EXPECT_EQ(u.provider_id + u.name + u.avatar_url, "fFU");
}

// ─── ID tokens ───────────────────────────────────────────────────────────────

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
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    size_t size = 256;
    std::vector<uint8_t> signature(size);
    EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key_);
    EVP_DigestSign(ctx, signature.data(), &size, reinterpret_cast<const uint8_t *>(input.data()), input.size());
    EVP_MD_CTX_free(ctx);
    return input + '.' + crypto::base64url_encode(std::span<const uint8_t>(signature), false);
  }
  std::string kid;

private:
  EVP_PKEY *key_;
};

class IdTokensTest : public testing::Test {
protected:
  IdTokensTest() {
    p.body("/keys", "{\"keys\":[" + key.jwk() + "]}");
    auto made = IdTokens::create({.name = "fake", .issuers = {"https://idp.example"}, .keys_url = p.server.base + "/keys", .audiences = {"web", "app"}});
    if (made) tokens.emplace(*made);
  }
  Result<UserInfo> check(const std::string &token, const std::string &nonce = "") {
    return wait_for<Result<UserInfo>>([&]() -> Task<Result<UserInfo>> { return tokens->check(token, nonce); });
  }
  static std::string payload(const std::string &more = "", const std::string &aud = "\"app\"", int64_t lives = 600) {
    const int64_t now = qbuem::auth::detail::now_in_seconds();
    return R"({"iss":"https://idp.example","sub":"u1","email":"a@b","email_verified":"true","aud":)" + aud + ",\"exp\":" + std::to_string(now + lives) + more + "}";
  }
  Provider p;
  Key key{"k1"};
  std::optional<IdTokens> tokens;
};

TEST_F(IdTokensTest, SayWhoItIs) {
  ASSERT_TRUE(tokens);
  const auto who = check(key.sign(payload(R"(,"nonce":"n1","name":"A")")), "n1");
  ASSERT_TRUE(who) << who.error().message();
  EXPECT_EQ(who->provider + who->provider_id + who->email + who->name, "fakeu1a@bA");
  EXPECT_TRUE(who->email_verified);
  EXPECT_TRUE(check(key.sign(payload("", R"(["x","web"])"))));
  EXPECT_EQ(p.count("/keys"), 1);
}

TEST_F(IdTokensTest, NotForUsNotFromThemNotNow) {
  ASSERT_TRUE(tokens);
  EXPECT_EQ(check(key.sign(payload("", "\"another\""))).error(), AuthError::InvalidToken);
  EXPECT_EQ(check(key.sign(payload("", "[]"))).error(), AuthError::InvalidToken);
  EXPECT_EQ(check(key.sign(payload("", "\"app\"", -61))).error(), AuthError::InvalidToken);
  EXPECT_EQ(check(key.sign(payload()), "n1").error(), AuthError::InvalidToken);
  EXPECT_EQ(check(key.sign(payload(R"(,"nonce":"n2")")), "n1").error(), AuthError::InvalidToken);
  EXPECT_EQ(check(key.sign(R"({"iss":"https://evil.example","sub":"u1","aud":"app","exp":9999999999})")).error(), AuthError::InvalidToken);
  EXPECT_EQ(check(key.sign(R"({"iss":"https://idp.example","sub":"u1","aud":"app"})")).error(), AuthError::InvalidToken);
  EXPECT_EQ(check(key.sign(R"({"iss":"https://idp.example","aud":"app","exp":9999999999})")).error(), AuthError::InvalidToken);
  const Key stranger("k1");
  EXPECT_EQ(check(stranger.sign(payload())).error(), AuthError::InvalidToken);
  for (const char *bad : {"", "a", "a.b.c", ".."}) EXPECT_EQ(check(bad).error(), AuthError::InvalidToken) << bad;
  // Signed with what everybody knows.
  EXPECT_EQ(check(crypto::encode_jwt_hs256(payload(), std::string_view(key.jwk()))).error(), AuthError::InvalidToken);
}

TEST_F(IdTokensTest, StrangeKeysDoNotCauseRequests) {
  ASSERT_TRUE(tokens);
  EXPECT_TRUE(check(key.sign(payload())));
  const Key next("k2");
  for (int i = 0; i < 5; ++i) EXPECT_FALSE(check(next.sign(payload())));
  EXPECT_EQ(p.count("/keys"), 1); // it has just been asked
}

TEST_F(IdTokensTest, WhileOneAsksTheOthersWait) {
  ASSERT_TRUE(tokens);
  p.delay_ms = 300;
  std::thread first([&] { EXPECT_TRUE(check(key.sign(payload()))); });
  std::this_thread::sleep_for(100ms);
  const auto who = check(key.sign(payload()));
  EXPECT_TRUE(who);
  first.join();
  EXPECT_EQ(p.count("/keys"), 1);
}

TEST_F(IdTokensTest, TheKeysCannotBeHad) {
  ASSERT_TRUE(tokens);
  p.body("/keys", "<html>");
  EXPECT_EQ(check(key.sign(payload())).error(), AuthError::BadResponse);
  p.body("/keys", "{\"keys\":[" + key.jwk() + "]}");
  EXPECT_TRUE(check(key.sign(payload()))); // the next one asks again
}

TEST_F(IdTokensTest, ManyAtOnceAskOnce) {
  ASSERT_TRUE(tokens);
  p.delay_ms = 50;
  const std::string token = key.sign(payload());
  std::vector<std::thread> all;
  std::atomic<int> good = 0;
  for (int i = 0; i < 8; ++i) all.emplace_back([&] { good += check(token) ? 1 : 0; });
  for (auto &t : all) t.join();
  EXPECT_EQ(good, 8);
  EXPECT_EQ(p.count("/keys"), 1);
}

TEST_F(IdTokensTest, ManyAtOnceFailOnce) {
  ASSERT_TRUE(tokens);
  p.body("/keys", "{}", 500);
  p.delay_ms = 300;
  const std::string token = key.sign(payload());
  std::vector<std::thread> all;
  std::atomic<int> failed = 0;
  const auto start = std::chrono::steady_clock::now();
  for (int i = 0; i < 8; ++i) all.emplace_back([&] { failed += check(token).error() == AuthError::BadResponse ? 1 : 0; });
  for (auto &t : all) t.join();
  EXPECT_EQ(failed, 8);
  EXPECT_LT(std::chrono::steady_clock::now() - start, 1500ms); // not one after the other, which takes 2.4 s
}

TEST(IdTokens, WhatCannotBe) {
  EXPECT_TRUE(IdTokens::create(google_id_tokens("x")));
  EXPECT_FALSE(IdTokens::create(google_id_tokens("")));
  auto i = apple_id_tokens("x");
  i.keys_url = "http://example.com/keys";
  EXPECT_FALSE(IdTokens::create(i));
}

// ─── Without memory ──────────────────────────────────────────────────────────

/// The first allocation of `once` fails, then the second and so on, in all threads: those of the servers too. It may say no or
/// throw, but not when there was enough. `after` has to work each time.
template <typename Once, typename After>
void at_every_place(Once once, After after) {
  set_unhandled_exception_handler([](const std::exception_ptr & /*e*/) {}); // they are expected, and would fill the screen
  long which = 0;
  for (; which < 3000; ++which) {
    bool ok = false;
    arm(which);
    try {
      ok = once();
    } catch (const std::bad_alloc &) { // that is what it is for
    } catch (const std::system_error &) {
    }
    g_is_armed = false;
    const bool was_hit = g_made > which;
    if (!was_hit) {
      EXPECT_TRUE(ok) << "with all the memory there is";
    }
    EXPECT_TRUE(after()) << "after allocation " << which << " has failed";
    if (!was_hit || testing::Test::HasFailure()) break;
  }
  set_unhandled_exception_handler(nullptr);
  EXPECT_GT(which, 5);
  EXPECT_LT(which, 3000);
  std::printf("  %ld places\n", which);
}
/// Many things one after the other on the same reactor, whose thread keeps its client for the provider.
class OneThread {
public:
  OneThread() : d_(1, kind()), thread_([this] { d_.run(); }) {
    (void)run([]() -> Task<bool> { co_return true; }); // it has begun: run() may throw if there is no memory to begin
  }
  OneThread(const OneThread &) = delete;
  OneThread &operator=(const OneThread &) = delete;
  ~OneThread() {
    d_.stop();
    thread_.join();
  }
  /// What `f` gives, or false if it throws.
  bool run(std::function<Task<bool>()> f) {
    std::promise<bool> done; // before anything can fail
    auto result = done.get_future();
    const bool armed = g_is_armed.exchange(false);
    d_.spawn([](std::function<Task<bool>()> *g, std::promise<bool> *p, bool arm) -> Task<void> {
      bool ok = false;
      g_is_armed = arm;
      try {
        ok = co_await (*g)();
      } catch (const std::bad_alloc &) {
      } catch (const std::system_error &) {
      }
      g_is_armed = false;
      p->set_value(ok);
    }(&f, &done, armed));
    if (result.wait_for(30s) != std::future_status::ready) {
      ADD_FAILURE() << "hangs after allocation " << g_fails << " has failed";
      std::_Exit(3);
    }
    return result.get();
  }

private:
  Dispatcher d_;
  std::thread thread_;
};

TEST(NoMemory, Tokens) {
  auto t = Tokens::create(kSecret, {.issuer = "me", .audience = "you"});
  ASSERT_TRUE(t);
  const Claims c{.sub = "a user whose name is long enough to need memory", .provider = "a provider with a long name", .email = "somebody@example.com"};
  const std::string good = t->issue(c);
  at_every_place(
      [&] {
        const auto made = Tokens::create(kSecret, {.issuer = "me", .audience = "you"});
        const auto read = made->check(made->issue(c));
        EXPECT_TRUE(!read || read->sub == c.sub);
        const auto claims = t->verify(good); // noexcept
        EXPECT_TRUE(!claims || (claims->subject == c.sub && claims->custom.size() == 3));
        return read && claims;
      },
      [&] { return t->verify(good).has_value() && !t->verify(good + "x"); });
}

TEST(NoMemory, ALogin) {
  Provider p;
  Shop shop(p);
  OneThread browser;
  const auto once = [&]() -> Task<bool> {
    auto first = fetch(shop.server.base + "/auth/login");
    first.max_redirects(0).timeout(5s);
    const auto out = co_await first.send();
    if (!out || out->status() != 303) co_return false;
    const std::string cookie(out->header("Set-Cookie"));
    auto second = fetch(shop.server.base + "/auth/callback?code=c&state=" + url_encode(field(out->header("Location"), "state")));
    second.header("Cookie", cookie.substr(0, cookie.find(';'))).max_redirects(0).timeout(5s);
    const auto back = co_await second.send();
    if (!back || back->status() != 200) co_return false;
    EXPECT_EQ(back->body(), "g-1"); // nobody else
    co_return true;
  };
  at_every_place([&] { return browser.run(once); }, [&] { return browser.run(once); });
}

TEST_F(IdTokensTest, WithoutMemory) {
  ASSERT_TRUE(tokens);
  const std::string good = key.sign(payload());
  const Key stranger("k1");
  const std::string bad = stranger.sign(payload());
  OneThread there;
  std::optional<IdTokens> fresh;
  at_every_place(
      [&] {
        return there.run([&]() -> Task<bool> {
          auto made = IdTokens::create({.name = "fake", .issuers = {"https://idp.example"}, .keys_url = p.server.base + "/keys", .audiences = {"app"}});
          if (!made) co_return false;
          fresh.emplace(std::move(*made));
          const auto who = co_await fresh->check(good, "");
          if (who) {
            EXPECT_EQ(who->provider_id, "u1");
          }
          EXPECT_FALSE(co_await fresh->check(bad, ""));
          co_return who.has_value();
        });
      },
      [&] {
        return !fresh || there.run([&]() -> Task<bool> { 
          if (!co_await fresh->check(good, "")) co_return false;
          co_return !(co_await fresh->check(bad, "")).has_value();
        });
      });
}

} // namespace
