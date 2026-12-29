#pragma once

/**
 * @file qbuem/auth/tokens.hpp
 * @brief JSON Web Tokens for your own users: made after a login, checked with each request.
 *
 * @code
 * auto tokens = Tokens::create(secret, {.issuer = "https://shop.example.com"});
 * if (!tokens) return tokens.error();                       // the secret is too short
 *
 * std::string access = tokens->issue({.sub = "42", .name = "Ada"});
 * std::optional<Claims> who = tokens->check(access);
 *
 * app.use(middleware::bearer_auth(std::make_shared<Tokens>(*tokens)));
 * app.get("/me", [](const Request &req, Response &res) { res.body(req.attribute("X-Auth-Sub")); });
 * @endcode
 *
 * They are signed with HS256: whoever knows the secret can make them. Give it at least 32 random
 * bytes, such as from `openssl rand -hex 32`.
 *
 * ## Two kinds
 * An **access token** is sent with each request, and nobody looks it up: it is good until it
 * expires, also after a logout. So it lives for an hour. A **refresh token** lives longer and is only
 * good for new access tokens; `check()` and the middleware refuse it. Each has an `id` of its own.
 * Keep that of the refresh token in your database to be able to withdraw it, and replace it each
 * time it is used: if an old one is seen again, somebody has stolen it (RFC 9700 §4.14).
 *
 * All functions may be called from any thread.
 */

#include <qbuem/common.hpp>
#include <qbuem/core/json_object.hpp>
#include <qbuem/core/text.hpp>
#include <qbuem/crypto/base64.hpp>
#include <qbuem/crypto/hmac.hpp>
#include <qbuem/crypto/jwt.hpp>
#include <qbuem/crypto/random.hpp>
#include <qbuem/middleware/token_auth.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace qbuem::auth {

/** @brief What a token says about its owner. Everybody who has it can read this. */
struct Claims {
  std::string sub = {};      ///< Who it is: the key in your database, not that of the provider.
  std::string provider = {}; ///< How they have logged in, such as "google".
  std::string email = {};
  std::string name = {};
  std::string id = {};  ///< Of this token. A random one if it is empty.
  int64_t iat = 0; ///< When it was made, in seconds since 1970. Set by `issue()`.
  int64_t exp = 0; ///< From when on it is not good any more. Set by `issue()`.
};

struct TokenOptions {
  std::string issuer = {};   ///< Tokens say this, and others are refused. Empty: not checked.
  std::string audience = {}; ///< Likewise: for which service they are.
  std::chrono::seconds access_lifetime = std::chrono::hours(1);
  std::chrono::seconds refresh_lifetime = std::chrono::days(30);
  std::chrono::seconds leeway{0};         ///< How much the clocks of your machines may differ.
  std::vector<std::string> old_secrets = {}; ///< Tokens made with these are still good.
};

namespace detail {

/// With the quotes. What is not UTF-8 becomes U+FFFD, for others would refuse the token.
inline void put_json(std::string &out, std::string_view s) {
  static constexpr char kHex[] = "0123456789abcdef"; // NOLINT(modernize-avoid-c-arrays)
  const bool is_good = qbuem::detail::valid_utf8(s);
  out += '"';
  for (size_t i = 0; i < s.size();) {
    const auto c = static_cast<unsigned char>(s[i]);
    if (c >= 0x80 && !is_good) {
      const size_t n = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : 2;
      const auto one = s.substr(i, n);
      if (one.size() == n && qbuem::detail::valid_utf8(one)) {
        out += one;
        i += n;
      } else {
        out += "\xEF\xBF\xBD";
        ++i;
      }
      continue;
    }
    ++i;
    if (c == '"' || c == '\\') (out += '\\') += static_cast<char>(c);
    else if (c < 0x20) ((out += "\\u00") += kHex[c >> 4U]) += kHex[c & 15U];
    else out += static_cast<char>(c);
  }
  out += '"';
}
inline void put_number(std::string &out, int64_t v) {
  char text[24]; // NOLINT(modernize-avoid-c-arrays,cppcoreguidelines-pro-type-member-init)
  out.append(text, std::to_chars(text, text + sizeof text, v).ptr);
}
/// Random, for whatever must not be guessed. Empty if the system has none.
template <size_t N>
std::string random_text() {
  const auto r = crypto::random_bytes<N>();
  return r ? crypto::base64url_encode(std::span<const uint8_t>(*r), false) : std::string{};
}
inline int64_t now_in_seconds() noexcept {
  return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

} // namespace detail

class Tokens final : public middleware::ITokenVerifier {
public:
  static constexpr size_t kLeastSecret = 32;

  /** @returns `errc::invalid_argument` if a secret has less than 32 bytes, or a lifetime is not positive. */
  [[nodiscard]] static Result<Tokens> create(std::string_view secret, TokenOptions options = {}) {
    Tokens t;
    t.keys_.emplace_back(secret);
    bool ok = secret.size() >= kLeastSecret && options.access_lifetime.count() > 0 && options.refresh_lifetime.count() > 0 && options.leeway.count() >= 0;
    for (const std::string &old : options.old_secrets) {
      ok = ok && old.size() >= kLeastSecret;
      t.keys_.emplace_back(old);
    }
    if (!ok) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
    options.old_secrets.clear();
    if (!options.issuer.empty()) detail::put_json(t.fixed_ += ",\"iss\":", options.issuer);
    if (!options.audience.empty()) detail::put_json(t.fixed_ += ",\"aud\":", options.audience);
    t.options_ = std::move(options);
    return t;
  }

  /** @brief An access token. `iat` and `exp` of the claims are not looked at. Empty if the system has no random numbers. */
  [[nodiscard]] std::string issue(const Claims &c) const { return make(c, "access", options_.access_lifetime); }
  /** @brief A token that is only good for `check_refresh()`. */
  [[nodiscard]] std::string issue_refresh(const Claims &c) const { return make(c, "refresh", options_.refresh_lifetime); }

  /** @returns Nothing unless it is an access token of ours that has not expired. */
  [[nodiscard]] std::optional<Claims> check(std::string_view token) const { return read(token, "access"); }
  /** @returns Nothing unless it is a refresh token of ours that has not expired. */
  [[nodiscard]] std::optional<Claims> check_refresh(std::string_view token) const { return read(token, "refresh"); }

  /** @brief For `middleware::bearer_auth()`: `X-Auth-Sub`, `X-Auth-provider`, `X-Auth-email`, `X-Auth-name`, `X-Auth-jti`. */
  /// Without memory it is nobody's token: if in doubt, no.
  std::optional<middleware::TokenClaims> verify(std::string_view token) noexcept override {
    try {
      return claims_of(token);
    } catch (const std::bad_alloc &) {
      return std::nullopt;
    }
  }

  [[nodiscard]] std::chrono::seconds access_lifetime() const noexcept { return options_.access_lifetime; }

private:
  Tokens() = default;

  [[nodiscard]] std::optional<middleware::TokenClaims> claims_of(std::string_view token) const {
    auto c = check(token);
    if (!c) return std::nullopt;
    middleware::TokenClaims to;
    to.subject = std::move(c->sub);
    to.issuer = options_.issuer;
    to.audience = options_.audience;
    to.exp = c->exp;
    const auto add = [&to](const char *name, std::string &value) {
      if (!value.empty()) to.custom.emplace(name, std::move(value));
    };
    add("provider", c->provider);
    add("email", c->email);
    add("name", c->name);
    add("jti", c->id);
    return to;
  }

  [[nodiscard]] std::string make(const Claims &c, std::string_view type, std::chrono::seconds lifetime) const {
    const int64_t now = detail::now_in_seconds();
    std::string json;
    json.reserve(160 + fixed_.size() + c.sub.size() + c.provider.size() + c.email.size() + c.name.size() + c.id.size());
    detail::put_json(json += "{\"sub\":", c.sub);
    json += fixed_;
    detail::put_number(json += ",\"iat\":", now);
    detail::put_number(json += ",\"exp\":", now + lifetime.count());
    ((json += ",\"type\":\"") += type) += '"';
    json += ",\"jti\":";
    if (c.id.empty()) {
      const auto random = crypto::random_bytes<12>();
      if (!random) return {};
      json += '"';
      crypto::detail::b64::append(json, *random, crypto::detail::b64::kUrl, false);
      json += '"';
    } else {
      detail::put_json(json, c.id);
    }
    if (!c.provider.empty()) detail::put_json(json += ",\"provider\":", c.provider);
    if (!c.email.empty()) detail::put_json(json += ",\"email\":", c.email);
    if (!c.name.empty()) detail::put_json(json += ",\"name\":", c.name);
    json += '}';

    static constexpr std::string_view kHeader = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."; // {"alg":"HS256","typ":"JWT"}
    std::string token;
    token.reserve(kHeader.size() + crypto::base64_encoded_size_nopad(json.size()) + 1 + crypto::base64_encoded_size_nopad(crypto::Sha256Digest{}.size()));
    token += kHeader;
    crypto::detail::b64::append(token, crypto::detail::bytes(json), crypto::detail::b64::kUrl, false);
    crypto::HmacSha256 mac = keys_.front();
    const auto signature = mac.compute(std::string_view(token));
    token += '.';
    crypto::detail::b64::append(token, signature, crypto::detail::b64::kUrl, false);
    return token;
  }

  [[nodiscard]] std::optional<Claims> read(std::string_view token, std::string_view type) const {
    const auto parts = crypto::split_jwt(token);
    if (!parts || !std::ranges::any_of(keys_, [&](const crypto::HmacSha256 &k) { return crypto::is_signed_hs256(*parts, k); })) return std::nullopt;
    return crypto::detail::with_base64url(parts->payload, [&](std::string_view json) { return claims(json, type); });
  }

  [[nodiscard]] std::optional<Claims> claims(std::string_view json, std::string_view type) const {
    using namespace qbuem::detail;
    Claims c;
    bool is_ours = options_.issuer.empty();
    bool is_for_us = options_.audience.empty();
    bool is_right = false;
    int64_t from = INT64_MIN;
    unsigned seen = 0; // nothing may be there twice: which of them counts?
    const auto once = [&seen](unsigned bit) { return ((std::exchange(seen, seen | bit) & bit) == 0); };
    const auto text = [](std::string_view raw, std::string &to) {
      auto s = json_string(raw);
      if (s) to = std::move(*s);
      return s.has_value();
    };
    const auto time = [](std::string_view raw, int64_t &to) {
      const auto v = json_integer(raw);
      to = v.value_or(0);
      return v.has_value();
    };
    const bool ok = json_members(json, [&](std::string_view name, std::string_view raw) {
      if (name == "sub") return once(1) && text(raw, c.sub);
      if (name == "exp") return once(2) && time(raw, c.exp);
      if (name == "iat") return once(4) && time(raw, c.iat);
      if (name == "nbf") return once(8) && time(raw, from);
      if (name == "jti") return once(16) && text(raw, c.id);
      if (name == "provider") return once(32) && text(raw, c.provider);
      if (name == "email") return once(64) && text(raw, c.email);
      if (name == "name") return once(128) && text(raw, c.name);
      if (name == "type") {
        const auto s = json_string(raw);
        is_right = s == type;
        return once(256) && s.has_value();
      }
      if (name == "iss") {
        if (!options_.issuer.empty()) is_ours = json_string(raw) == options_.issuer;
        return once(512);
      }
      if (name == "aud") {
        const auto is_it = [&](std::string_view one) {
          const auto s = json_string(one);
          is_for_us = is_for_us || s == options_.audience;
          return s.has_value();
        };
        return once(1024) && (raw.starts_with('[') ? json_elements(raw, is_it) : is_it(raw));
      }
      return true;
    });
    if (!ok || !is_ours || !is_for_us || !is_right || (seen & 3U) != 3U) return std::nullopt;
    const int64_t now = detail::now_in_seconds();
    const int64_t leeway = options_.leeway.count();
    // `exp` is the first second at which it is not good any more (RFC 7519 §4.1.4).
    if (now - leeway >= c.exp || now + leeway < from) return std::nullopt;
    return c;
  }

  TokenOptions options_;
  std::string fixed_; ///< Claims that are the same in all of them.
  std::vector<crypto::HmacSha256> keys_;
};

} // namespace qbuem::auth
