cmake_minimum_required(VERSION 3.20)
project(qbuem-auth
    VERSION 2.1.0
    LANGUAGES CXX
    DESCRIPTION "Logins and tokens for qbuem-stack"
    HOMEPAGE_URL "https://github.com/qbuem/qbuem-auth")

get_property(_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(CMAKE_SOURCE_DIR STREQUAL PROJECT_SOURCE_DIR)
    set(QBUEM_AUTH_TOP_LEVEL ON)
    if(NOT _multi_config AND NOT CMAKE_BUILD_TYPE)
        message(STATUS "[qbuem-auth] No CMAKE_BUILD_TYPE given: Release")
        set(CMAKE_BUILD_TYPE Release CACHE STRING "Type of the build" FORCE)
    endif()
else()
    set(QBUEM_AUTH_TOP_LEVEL OFF)
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT DEFINED CMAKE_POSITION_INDEPENDENT_CODE)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()

include(CMakePackageConfigHelpers)
include(FetchContent)
include(GNUInstallDirs)

# ── Options ──────────────────────────────────────────────────────────────────
option(QBUEM_AUTH_LOGIN "Logins with other providers and their ID tokens, needs OpenSSL" ON)
option(QBUEM_AUTH_BUILD_TESTS "Build the tests"          ${QBUEM_AUTH_TOP_LEVEL})
option(QBUEM_AUTH_BUILD_BENCH "Build the benchmarks"     ${QBUEM_AUTH_TOP_LEVEL})
option(QBUEM_AUTH_INSTALL     "Generate install rules"   ${QBUEM_AUTH_TOP_LEVEL})
option(QBUEM_AUTH_WERROR      "Treat warnings as errors" OFF)
set(QBUEM_AUTH_SANITIZE "" CACHE STRING "Sanitizers for everything: asan (with UBSan) | tsan")
set(QBUEM_AUTH_STACK_TAG "v4.2.0" CACHE STRING "qbuem-stack, if it is neither part of the project nor installed")

if(QBUEM_AUTH_SANITIZE STREQUAL "asan")
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1)
    add_link_options(-fsanitize=address,undefined)
elseif(QBUEM_AUTH_SANITIZE STREQUAL "tsan")
    add_compile_options(-fsanitize=thread -fno-omit-frame-pointer -g -O1)
    add_link_options(-fsanitize=thread)
elseif(NOT QBUEM_AUTH_SANITIZE STREQUAL "")
    message(FATAL_ERROR "QBUEM_AUTH_SANITIZE is asan or tsan")
endif()

# ── qbuem-stack ──────────────────────────────────────────────────────────────
# Part of the project already, installed, or fetched. -DFETCHCONTENT_SOURCE_DIR_QBUEM_STACK=<dir>
# takes one from the disk.
if(NOT TARGET qbuem-stack::http AND NOT FETCHCONTENT_SOURCE_DIR_QBUEM_STACK)
    find_package(qbuem-stack 4.2 QUIET)
endif()
if(NOT TARGET qbuem-stack::http)
    FetchContent_Declare(qbuem_stack
        GIT_REPOSITORY https://github.com/qbuem/qbuem-stack.git
        GIT_TAG        ${QBUEM_AUTH_STACK_TAG})
    set(QBUEM_INSTALL ${QBUEM_AUTH_INSTALL} CACHE BOOL "" FORCE) # what is installed here refers to it
    FetchContent_MakeAvailable(qbuem_stack)
endif()

# ── Libraries ────────────────────────────────────────────────────────────────
set(QBUEM_AUTH_MODULES "")

# qbuem_auth_module(<name> [SOURCES <file>...] [DEPS <library>...] [PRIVATE_DEPS <library>...])
function(qbuem_auth_module name)
    cmake_parse_arguments(ARG "" "" "SOURCES;DEPS;PRIVATE_DEPS" ${ARGN})
    set(target qbuem_auth_${name})
    if(ARG_SOURCES)
        set(scope PUBLIC)
        add_library(${target} ${ARG_SOURCES})
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic $<$<BOOL:${QBUEM_AUTH_WERROR}>:-Werror>)
        set_target_properties(${target} PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR}
            INSTALL_RPATH "$<IF:$<PLATFORM_ID:Darwin>,@loader_path,$ORIGIN>") # the libraries it needs are beside it
        target_link_libraries(${target} PRIVATE ${ARG_PRIVATE_DEPS})
    else()
        set(scope INTERFACE)
        add_library(${target} INTERFACE)
    endif()
    add_library(qbuem-auth::${name} ALIAS ${target})
    set_target_properties(${target} PROPERTIES EXPORT_NAME ${name})
    target_include_directories(${target} ${scope}
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
    target_compile_features(${target} ${scope} cxx_std_23)
    target_link_libraries(${target} ${scope} qbuem-stack::http ${ARG_DEPS})
    set(QBUEM_AUTH_MODULES ${QBUEM_AUTH_MODULES} ${target} PARENT_SCOPE)
endfunction()

qbuem_auth_module(tokens)
if(QBUEM_AUTH_LOGIN)
    find_package(OpenSSL 3.0 QUIET)
    if(NOT OPENSSL_FOUND)
        message(FATAL_ERROR "[qbuem-auth] Logins need OpenSSL 3.0 or later, which was not found. For tokens only: -DQBUEM_AUTH_LOGIN=OFF")
    endif()
    qbuem_auth_module(tls DEPS OpenSSL::SSL OpenSSL::Crypto)
    target_include_directories(qbuem_auth_tls INTERFACE $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/tls/include>)
    qbuem_auth_module(login SOURCES src/oauth.cpp src/id_tokens.cpp DEPS qbuem_auth_tokens PRIVATE_DEPS qbuem_auth_tls)
endif()

# Everything there is.
add_library(qbuem_auth INTERFACE)
add_library(qbuem-auth::auth ALIAS qbuem_auth)
set_target_properties(qbuem_auth PROPERTIES EXPORT_NAME auth)
target_link_libraries(qbuem_auth INTERFACE ${QBUEM_AUTH_MODULES})
list(APPEND QBUEM_AUTH_MODULES qbuem_auth)

# ── Installation ─────────────────────────────────────────────────────────────
if(QBUEM_AUTH_INSTALL)
    set(_package ${CMAKE_INSTALL_LIBDIR}/cmake/qbuem-auth)
    install(TARGETS ${QBUEM_AUTH_MODULES} EXPORT qbuem-auth-targets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
    install(DIRECTORY include/qbuem DESTINATION ${CMAKE_INSTALL_INCLUDEDIR} FILES_MATCHING PATTERN "*.hpp")
    if(QBUEM_AUTH_LOGIN)
        install(DIRECTORY tls/include/qbuem DESTINATION ${CMAKE_INSTALL_INCLUDEDIR} FILES_MATCHING PATTERN "*.hpp")
    endif()
    install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/qbuem-auth)
    install(EXPORT qbuem-auth-targets NAMESPACE qbuem-auth:: DESTINATION ${_package})
    configure_package_config_file(cmake/qbuem-auth-config.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/qbuem-auth-config.cmake INSTALL_DESTINATION ${_package})
    write_basic_package_version_file(${CMAKE_CURRENT_BINARY_DIR}/qbuem-auth-config-version.cmake
        VERSION ${PROJECT_VERSION} COMPATIBILITY SameMajorVersion)
    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/qbuem-auth-config.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/qbuem-auth-config-version.cmake
        DESTINATION ${_package})
endif()

# ── Tests and benchmarks ─────────────────────────────────────────────────────
if(QBUEM_AUTH_BUILD_TESTS)
    enable_testing()
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG        v1.14.0)
    FetchContent_MakeAvailable(googletest)
    add_subdirectory(tests)
endif()
if(QBUEM_AUTH_BUILD_BENCH)
    add_subdirectory(bench)
endif()
