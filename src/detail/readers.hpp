#pragma once

/// What providers send, and what is in the cookie of a login. No I/O: this is what is fuzzed.

#include <qbuem/auth/oauth.hpp>

#include <qbuem/core/json_object.hpp>
#include <qbuem/crypto/base64.hpp>
#include <qbuem/crypto/secretbox.hpp>

#include <charconv>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace qbuem::auth::detail {

/// A member as text, also if it is a number: some providers have their ids like that. Empty for null and others.
inline std::string text_of(std::string_view json, std::string_view name) {
  const auto raw = qbuem::detail::json_member(json, name);
  if (!raw || raw->empty()) return {};
  if (raw->front() == '"') return qbuem::detail::json_string(*raw).value_or(std::string{});
  if (raw->find_first_not_of("0123456789") == std::string_view::npos) return std::string(*raw);
  return {};
}
/// True, also as text, as Apple has it.
inline bool is_true(std::string_view json, std::string_view name) {
  const auto raw = qbuem::detail::json_member(json, name);
  return raw && (*raw == "true" || *raw == "\"true\"");
}
/// An object in it. An empty one if there is none.
inline std::string_view object_in(std::string_view json, std::string_view name) {
  const auto raw = qbuem::detail::json_member(json, name);
  return raw && raw->starts_with('{') ? *raw : std::string_view("{}");
}

// ── Providers ───────────────────────────────────────────────────────────────

inline bool read_oidc(std::string_view j, UserInfo &u) {
  u.provider_id = text_of(j, "sub");
  u.email = text_of(j, "email");
  u.email_verified = !u.email.empty() && is_true(j, "email_verified");
  u.name = text_of(j, "name");
  u.avatar_url = text_of(j, "picture");
  return !u.provider_id.empty();
}
inline bool read_github(std::string_view j, UserInfo &u) {
  u.provider_id = text_of(j, "id");
  u.email = text_of(j, "email");
  u.name = text_of(j, "name");
  if (u.name.empty()) u.name = text_of(j, "login");
  u.avatar_url = text_of(j, "avatar_url");
  return !u.provider_id.empty();
}
/// The main address of all.
inline bool read_github_emails(std::string_view j, UserInfo &u) {
  return qbuem::detail::json_elements(j, [&u](std::string_view one) {
    if (!is_true(one, "primary")) return true;
    u.email = text_of(one, "email");
    u.email_verified = !u.email.empty() && is_true(one, "verified");
    return true;
  });
}
inline bool read_discord(std::string_view j, UserInfo &u) {
  u.provider_id = text_of(j, "id");
  u.email = text_of(j, "email");
  u.email_verified = !u.email.empty() && is_true(j, "verified");
  u.name = text_of(j, "global_name");
  if (u.name.empty()) u.name = text_of(j, "username");
  const std::string avatar = text_of(j, "avatar");
  const bool is_plain = avatar.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyz_") == std::string::npos;
  if (!avatar.empty() && is_plain) u.avatar_url = "https://cdn.discordapp.com/avatars/" + u.provider_id + "/" + avatar + ".png";
  return !u.provider_id.empty() && u.provider_id.find_first_not_of("0123456789") == std::string::npos;
}
inline bool read_microsoft(std::string_view j, UserInfo &u) {
  u.provider_id = text_of(j, "id");
  u.email = text_of(j, "mail");
  if (u.email.empty()) u.email = text_of(j, "userPrincipalName");
  u.name = text_of(j, "displayName");
  return !u.provider_id.empty();
}
inline bool read_facebook(std::string_view j, UserInfo &u) {
  u.provider_id = text_of(j, "id");
  u.email = text_of(j, "email");
  u.name = text_of(j, "name");
  u.avatar_url = text_of(object_in(object_in(j, "picture"), "data"), "url");
  return !u.provider_id.empty();
}
inline bool read_naver(std::string_view j, UserInfo &u) {
  const auto r = object_in(j, "response");
  u.provider_id = text_of(r, "id");
  u.email = text_of(r, "email");
  u.name = text_of(r, "name");
  if (u.name.empty()) u.name = text_of(r, "nickname");
  u.avatar_url = text_of(r, "profile_image");
  return text_of(j, "resultcode") == "00" && !u.provider_id.empty();
}
inline bool read_kakao(std::string_view j, UserInfo &u) {
  const auto account = object_in(j, "kakao_account");
  const auto profile = object_in(account, "profile");
  u.provider_id = text_of(j, "id");
  u.email = text_of(account, "email");
  u.email_verified = !u.email.empty() && is_true(account, "is_email_valid") && is_true(account, "is_email_verified");
  u.name = text_of(profile, "nickname");
  u.avatar_url = text_of(profile, "profile_image_url");
  return !u.provider_id.empty();
}

/// May stand in a header.
inline bool is_token(std::string_view s) noexcept {
  for (const char c : s)
    if (c <= ' ' || c >= 0x7f) return false;
  return !s.empty();
}
inline bool read_tokens(std::string_view j, oauth::ProviderTokens &t) {
  t.access_token = text_of(j, "access_token");
  t.refresh_token = text_of(j, "refresh_token");
  t.id_token = text_of(j, "id_token");
  t.scope = text_of(j, "scope");
  const std::string seconds = text_of(j, "expires_in"); // Naver has it as text
  (void)std::from_chars(seconds.data(), seconds.data() + seconds.size(), t.expires_in);
  return is_token(t.access_token);
}

// ── The cookie ──────────────────────────────────────────────────────────────

/// Whether it is a path of the same server for each browser: "//host" and "/\host" lead elsewhere.
inline bool is_local_path(std::string_view s) noexcept {
  if (!s.starts_with('/') || s.size() > 1024 || (s.size() > 1 && (s[1] == '/' || s[1] == '\\'))) return false;
  for (const char c : s)
    if (static_cast<unsigned char>(c) <= ' ' || c >= 0x7f || c == '\\') return false; // browsers leave out tabs and line breaks
  return true;
}

/// What has to be known when the browser comes back.
struct Journey {
  std::string state = {};
  std::string verifier = {};
  std::string return_to = {};
  int64_t until = 0;

  [[nodiscard]] Result<std::string> seal(const crypto::AeadKey &key, std::string_view about) const {
    const auto box = crypto::seal_easy(key, std::to_string(until) + '\n' + state + '\n' + verifier + '\n' + return_to, about);
    if (!box) return std::unexpected(box.error());
    return crypto::base64url_encode(std::span<const uint8_t>(*box), false);
  }
  static std::optional<Journey> open(const crypto::AeadKey &key, std::string_view cookie, std::string_view about, int64_t now) {
    if (cookie.size() > 4096) return std::nullopt;
    const auto box = crypto::base64url_decode(cookie);
    if (!box) return std::nullopt;
    const auto plain = crypto::open_easy(key, crypto::detail::bytes(*box), crypto::detail::bytes(about));
    if (!plain) return std::nullopt;
    std::string_view rest(reinterpret_cast<const char *>(plain->data()), plain->size());
    const auto next = [&rest] {
      const size_t end = std::min(rest.find('\n'), rest.size());
      const std::string_view one = rest.substr(0, end);
      rest.remove_prefix(std::min(end + 1, rest.size()));
      return one;
    };
    Journey j;
    const std::string_view until = next();
    if (std::from_chars(until.data(), until.data() + until.size(), j.until).ec != std::errc{} || now >= j.until) return std::nullopt;
    j.state = next();
    j.verifier = next();
    j.return_to = next();
    if (j.state.empty()) return std::nullopt;
    return j;
  }
};

} // namespace qbuem::auth::detail
