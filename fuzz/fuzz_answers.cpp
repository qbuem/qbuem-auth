// What a provider sends, and what a browser sends back as the cookie of a login.
#include "../src/detail/readers.hpp"

#include <cstdlib>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  using namespace qbuem;
  using namespace qbuem::auth;
  const std::string_view text(reinterpret_cast<const char *>(data), size);
  namespace answers = qbuem::auth::detail;
  using Read = bool (*)(std::string_view, UserInfo &);
  for (const Read read : {Read{answers::read_oidc}, Read{answers::read_github}, Read{answers::read_discord}, Read{answers::read_microsoft},
                          Read{answers::read_facebook}, Read{answers::read_naver}, Read{answers::read_kakao}}) {
    UserInfo u;
    if (read(text, u) && u.provider_id.empty()) std::abort();
    if (u.email_verified && u.email.empty()) std::abort();
  }
  UserInfo u;
  (void)answers::read_github_emails(text, u);
  if (u.email_verified && u.email.empty()) std::abort();
  oauth::ProviderTokens t;
  if (answers::read_tokens(text, t) && t.access_token.find_first_of("\r\n ") != std::string::npos) std::abort();

  const crypto::AeadKey key{1, 2, 3};
  if (answers::Journey::open(key, text, "x", 0)) std::abort(); // nobody can guess one
  if (answers::is_local_path(text)) {
    answers::Journey j{.state = "state", .verifier = "v", .return_to = std::string(text), .until = 10};
    const auto cookie = j.seal(key, "x");
    const auto back = answers::Journey::open(key, *cookie, "x", 9);
    if (!back || back->return_to != text || back->state != "state" || back->verifier != "v") std::abort();
    if (answers::Journey::open(key, *cookie, "x", 10) || answers::Journey::open(key, *cookie, "y", 9)) std::abort();
  }
  return 0;
}
