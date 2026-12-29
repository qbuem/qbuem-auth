#include <qbuem/auth/id_tokens.hpp>

#include "detail/http.hpp"
#include "detail/readers.hpp"

#include <qbuem/middleware/rs256_verifier.hpp>

#include <algorithm>
#include <mutex>

namespace qbuem::auth {

using detail::fail;
using detail::Http;
using Clock = std::chrono::steady_clock;

constexpr auto kKeysAreNew = std::chrono::hours(24);
constexpr auto kBetweenRequests = std::chrono::seconds(30); ///< Whoever sends tokens with made-up keys must not cause more.

IdTokenIssuer google_id_tokens(std::string client_id) {
  return {.name = "google", .issuers = {"https://accounts.google.com", "accounts.google.com"}, .keys_url = "https://www.googleapis.com/oauth2/v3/certs", .audiences = {std::move(client_id)}};
}
IdTokenIssuer apple_id_tokens(std::string client_id) {
  return {.name = "apple", .issuers = {"https://appleid.apple.com"}, .keys_url = "https://appleid.apple.com/auth/keys", .audiences = {std::move(client_id)}};
}
IdTokenIssuer kakao_id_tokens(std::string client_id) {
  return {.name = "kakao", .issuers = {"https://kauth.kakao.com"}, .keys_url = "https://kauth.kakao.com/.well-known/jwks.json", .audiences = {std::move(client_id)}};
}

struct IdTokens::State {
  explicit State(IdTokenIssuer i) : issuer(std::move(i)) { verifier.require_expiry().leeway(std::chrono::seconds(60)); }

  enum class Next : uint8_t { Check, Ask, Wait, Fail };
  /// What to do with a token whose key has this name. Whoever gets `Ask` does it for all.
  /// @param since When it has come: if asking fails after that, it fails too, and does not begin again.
  Next next_for(const std::string &kid, Clock::time_point since) {
    const std::scoped_lock lock(mutex);
    const auto now = Clock::now();
    const bool is_known = std::ranges::contains(names, kid);
    if (is_asking) return is_known ? Next::Check : Next::Wait;
    if (!has_keys && failure && failed_at >= since) return Next::Fail;
    if (has_keys && is_known && now - got_at <= kKeysAreNew) return Next::Check;
    if (has_keys && now - asked_at < kBetweenRequests) return Next::Check;
    is_asking = true;
    asked_at = now;
    return Next::Ask;
  }

  IdTokenIssuer issuer;
  std::shared_ptr<const Http> http;
  middleware::Rs256JwtVerifier verifier{std::vector<middleware::JwkRsaKey>{}};
  std::mutex mutex;
  std::vector<std::string> names; ///< Of the keys.
  bool has_keys = false;
  bool is_asking = false;
  std::error_code failure; ///< Of the last attempt.
  Clock::time_point failed_at;
  Clock::time_point asked_at;
  Clock::time_point got_at;
};

Result<IdTokens> IdTokens::create(IdTokenIssuer issuer, const oauth::LoginOptions &options) {
  const auto is_empty = [](const std::vector<std::string> &all) { return all.empty() || std::ranges::contains(all, std::string{}); };
  if (is_empty(issuer.issuers) || is_empty(issuer.audiences) || !detail::is_safe_url(issuer.keys_url))
    return fail(std::make_error_code(std::errc::invalid_argument), "issuers, audiences or a safe keys_url are missing");
  auto http = Http::create(options);
  if (!http) return std::unexpected(http.error());
  auto s = std::make_shared<State>(std::move(issuer));
  s->http = std::move(*http);
  return IdTokens(std::move(s));
}

Task<Result<UserInfo>> IdTokens::check(std::string token, std::string nonce) const {
  const std::shared_ptr<State> s = state_;
  detail::last_error_text().clear();
  const auto parts = crypto::split_jwt(token);
  const auto header = parts ? crypto::read_jwt_header(parts->header) : std::nullopt;
  if (!header || header->alg != "RS256") co_return fail(AuthError::InvalidToken, "not signed with RS256");

  const auto since = Clock::now();
  auto next = s->next_for(header->kid, since);
  while (next == State::Next::Wait) { // ends: asking has a time limit
    co_await sleep(5);
    next = s->next_for(header->kid, since);
  }
  if (next == State::Next::Fail) {
    const std::scoped_lock lock(s->mutex);
    co_return fail(s->failure, s->issuer.keys_url + ": " + s->failure.message());
  }
  if (next == State::Next::Ask) {
    struct Asking {
      State &of;
      explicit Asking(State &x) : of(x) {}
      Asking(const Asking &) = delete;
      Asking &operator=(const Asking &) = delete;
      ~Asking() {
        const std::scoped_lock lock(of.mutex);
        of.is_asking = false;
      }
    } asking(*s);
    const auto request = Http::request(s->http, s->issuer.keys_url);
    const auto r = co_await request.send();
    const auto keys = r && r->ok() ? middleware::parse_jwks(r->body()) : std::vector<middleware::JwkRsaKey>{};
    if (keys.empty()) {
      const std::scoped_lock lock(s->mutex);
      s->failure = r ? make_error_code(AuthError::BadResponse) : r.error();
      s->failed_at = Clock::now();
      // The old ones are good for a while if the provider cannot be reached.
      if (!s->has_keys) co_return fail(s->failure, s->issuer.keys_url + ": " + s->failure.message());
    } else {
      std::vector<std::string> names;
      names.reserve(keys.size());
      for (const auto &k : keys) names.push_back(k.kid);
      s->verifier.set_keys(keys);
      const std::scoped_lock lock(s->mutex);
      s->names = std::move(names);
      s->has_keys = true;
      s->got_at = Clock::now();
    }
  }

  if (!s->verifier.verify(token)) co_return fail(AuthError::InvalidToken, "the signature or the time");
  // It is from them. For whom, and about whom?
  const auto payload = crypto::base64url_decode(parts->payload);
  if (!payload) co_return std::unexpected(AuthError::InvalidToken);
  if (!std::ranges::contains(s->issuer.issuers, detail::text_of(*payload, "iss"))) co_return fail(AuthError::InvalidToken, "from another issuer");
  bool is_for_us = false;
  const auto is_it = [&](std::string_view raw) {
    const auto one = qbuem::detail::json_string(raw);
    is_for_us = is_for_us || (one && std::ranges::contains(s->issuer.audiences, *one));
    return one.has_value();
  };
  const auto aud = qbuem::detail::json_member(*payload, "aud");
  if (!aud || !(aud->starts_with('[') ? qbuem::detail::json_elements(*aud, is_it) : is_it(*aud)) || !is_for_us) co_return fail(AuthError::InvalidToken, "for another application");
  if (!nonce.empty() && detail::text_of(*payload, "nonce") != nonce) co_return fail(AuthError::InvalidToken, "another nonce");
  UserInfo u;
  if (!detail::read_oidc(*payload, u)) co_return fail(AuthError::InvalidToken, "about nobody");
  if (u.name.empty()) u.name = detail::text_of(*payload, "nickname"); // Kakao
  u.provider = s->issuer.name;
  co_return u;
}

} // namespace qbuem::auth
