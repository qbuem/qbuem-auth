#pragma once

/// How to reach a provider.

#include <qbuem/auth/oauth.hpp>

#include <qbuem/auth/tls.hpp>
#include <qbuem/http/fetch.hpp>

#include <algorithm>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace qbuem::auth::detail {

inline std::string &last_error_text() {
  thread_local std::string text;
  return text;
}
inline std::unexpected<std::error_code> fail(std::error_code e, std::string why) {
  last_error_text() = std::move(why);
  return std::unexpected(e);
}

/// `https`, or to this machine.
inline bool is_safe_url(std::string_view url) {
  const auto u = ParsedUrl::parse(url);
  return u && (u->scheme == "https" || u->host == "localhost" || u->host == "127.0.0.1" || u->host == "::1");
}

/// A client for each thread that asks, because connections belong to one.
class Http {
public:
  static Result<std::shared_ptr<const Http>> create(const oauth::LoginOptions &options) {
    TlsContext::Options o;
    o.ca_file = options.ca_file;
    auto tls = TlsContext::client(o);
    if (!tls) return fail(tls.error(), "TLS: " + tls.error().message());
    return std::make_shared<const Http>(std::move(*tls), options.timeout);
  }
  Http(TlsContext tls, std::chrono::milliseconds timeout) : tls_(std::move(tls)), timeout_(timeout) {}

  static FetchRequest request(const std::shared_ptr<const Http> &self, std::string_view url) {
    struct Known {
      std::weak_ptr<const Http> of;
      FetchClient client;
    };
    thread_local std::vector<Known> all;
    std::erase_if(all, [](const Known &k) { return k.of.expired(); });
    auto it = std::ranges::find_if(all, [&](const Known &k) { return k.of.lock() == self; });
    if (it == all.end()) {
      Known one{self, FetchClient({.timeout = self->timeout_, .max_redirects = 0, .max_body = size_t{1024} * 1024})};
      one.client.set_tls(tls_connector(self->tls_)); // before it is kept: if this throws, there must not be one without
      all.push_back(std::move(one));
      it = all.end() - 1;
    }
    auto r = it->client.request(url);
    r.header("Accept", "application/json").header("User-Agent", "qbuem-auth");
    return r;
  }

private:
  TlsContext tls_;
  std::chrono::milliseconds timeout_;
};

} // namespace qbuem::auth::detail
