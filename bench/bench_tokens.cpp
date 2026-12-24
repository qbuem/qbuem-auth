// Making and checking tokens. Each number is the mean of 100, a clock takes too long for one.
#include "meter.hpp"

#include <qbuem/auth/tokens.hpp>

#include <string>

int main() {
  using namespace qbuem::auth;
  auto tokens = Tokens::create(std::string(32, 's'), {.issuer = "https://shop.example.com", .audience = "shop"});
  if (!tokens) return 1;
  const Claims who{.sub = "1234567", .provider = "google", .email = "ada@example.com", .name = "Ada Lovelace"};
  const std::string token = tokens->issue(who);
  std::printf("a token of %zu bytes; divide by 100\n", token.size());
  size_t sum = 0;
  for (int round = 0; round < 2; ++round) {
    {
      Meter m("100 x issue", 20000);
      for (int i = 0; i < 20000; ++i) {
        m.begin();
        for (int k = 0; k < 100; ++k) sum += tokens->issue(who).size();
        m.end();
      }
    }
    {
      Meter m("100 x check", 20000);
      for (int i = 0; i < 20000; ++i) {
        m.begin();
        for (int k = 0; k < 100; ++k) sum += tokens->check(token)->sub.size();
        m.end();
      }
    }
  }
  return sum == 0 ? 1 : 0;
}
