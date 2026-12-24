#pragma once

/**
 * @file qbuem/auth/id_tokens.hpp
 * @brief Checks the ID tokens that an app on a phone, or a page, gets from a provider and sends to you.
 *
 * @code
 * auto google = IdTokens::create(google_id_tokens("1234.apps.googleusercontent.com"));
 * Result<UserInfo> who = co_await google->check(token, nonce);
 * @endcode
 *
 * The keys of the provider are fetched when they are needed, and again after a day or if a
 * token names one that is not known. Then a check takes some 30 µs and no request.
 *
 * It says who somebody is, for **this** application: tokens for others are refused. Give the app a random
 * `nonce` before, and check that it comes back: otherwise a stolen token can be used until it expires.
 */

#include <qbuem/auth/oauth.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace qbuem::auth {

struct IdTokenIssuer {
  std::string name;                 ///< For `UserInfo::provider`.
  std::vector<std::string> issuers; ///< Any of these as `iss`.
  std::string keys_url;             ///< The `jwks_uri`. Only keys for RS256 are used.
  std::vector<std::string> audiences; ///< Your client ids, one for each kind of app. Any of these as `aud`.
};
[[nodiscard]] IdTokenIssuer google_id_tokens(std::string client_id);
/** @param client_id The bundle id of the app, or the Services ID for the web. */
[[nodiscard]] IdTokenIssuer apple_id_tokens(std::string client_id);
[[nodiscard]] IdTokenIssuer kakao_id_tokens(std::string client_id);

class IdTokens {
public:
  /** @returns `errc::invalid_argument` if something is missing or `keys_url` is not safe, or an error of TLS. */
  [[nodiscard]] static Result<IdTokens> create(IdTokenIssuer issuer, const oauth::LoginOptions &options = {});

  /**
   * @param nonce The one that the token has to have. Empty: not looked at.
   * @returns `AuthError::InvalidToken`, or why there were no keys.
   */
  [[nodiscard]] Task<Result<UserInfo>> check(std::string token, std::string nonce = {}) const;

private:
  struct State;
  explicit IdTokens(std::shared_ptr<State> s) : state_(std::move(s)) {}
  std::shared_ptr<State> state_;
};

} // namespace qbuem::auth
