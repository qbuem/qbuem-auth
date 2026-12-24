# For whoever works on qbuem-auth

Logins on qbuem-stack. What each part does for its users stands at the top of its header, and only there.
[llms.txt](llms.txt) has the rules for using it.

## Where things are

| | |
|---|---|
| `include/qbuem/auth/` | the interface; `tokens.hpp` and `session.hpp` are all in headers |
| `src/oauth.cpp`, `src/id_tokens.cpp` | logins and ID tokens |
| `src/detail/readers.hpp` | answers of providers and the cookie of a login, without any I/O: this is fuzzed |
| `src/detail/http.hpp` | an HTTP client for each thread |
| `tests/login_test.cpp` | a browser, a server and a provider |

## Rules

- English everywhere in the repository.
- Nothing from a browser or a provider is trusted, and nothing is asked of a provider before `state` is known to be right.
- JSON is read with `core/json_object.hpp`, never searched for text. Something that is there twice or of the wrong type is an error.
- Never compare secrets with `==`, never put one into an error or a URL, never follow a redirect with one.
- `email_verified` is true only if the provider says so in words.
- Cryptography comes from qbuem-stack or OpenSSL. None is written here.
- A new provider is a function that gives an `oauth::Provider`, a reader, and an example of its answer in the tests and in `fuzz/seeds`.
- Numbers in the README are measured, with the ones that are worse than those of others.

## Before a commit

```sh
cmake -B build -DQBUEM_AUTH_WERROR=ON && cmake --build build -j && ctest --test-dir build
STACK=../qbuem-stack tool/check_headers.sh
STACK=../qbuem-stack tool/check_docs.py
STACK=../qbuem-stack tool/test_package.sh
CXX=clang++ STACK=../qbuem-stack fuzz/run_fuzz.sh
```

Also with `-DQBUEM_AUTH_SANITIZE=asan` and `=tsan`, and on Linux with `QBUEM_TEST_REACTOR=epoll` and `=io_uring`.

On macOS, TSan reports races between the `errno` of a thread that has ended and that of a new one. That is an error of TSan: a
program with nothing but `std::thread` and `errno` shows it too. Linux decides.
