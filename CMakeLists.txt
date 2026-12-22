cmake_minimum_required(VERSION 3.27...4.2.0)

# ---- Project ----

# strongly encouraged to enable this globally to avoid conflicts between -Wpedantic being enabled
# and -std=c++23 and -std=gnu++23 for example when compiling with PCH enabled
set(CMAKE_CXX_EXTENSIONS OFF)

set(TOTP_PROJECT_VERSION
    "0.0.1"
    CACHE STRING "Project version"
)
string(REGEX REPLACE "^[vV]" "" TOTP_PROJECT_VERSION "${TOTP_PROJECT_VERSION}")

project(
  totp
  VERSION ${TOTP_PROJECT_VERSION}
  LANGUAGES CXX
  DESCRIPTION "C++ 23 Time-based One-Time Password library"
)

set(${PROJECT_NAME}_PROJECT_VERSION
    "v0.0.1"
    CACHE STRING "Project version"
)
string(REGEX REPLACE "^[vV]" "" ${PROJECT_NAME}_PROJECT_VERSION
                     "${${PROJECT_NAME}_PROJECT_VERSION}"
)

project(${PROJECT_NAME} VERSION "${${PROJECT_NAME}_PROJECT_VERSION}")

option(${PROJECT_NAME}_BUILD_TESTS "Build test" OFF)
option(${PROJECT_NAME}_BUILD_FUZZ_TESTS "Build fuzz tests" OFF)
option(${PROJECT_NAME}_ENABLE_CODE_ANALYSIS "Run static code analysis" OFF)
option(${PROJECT_NAME}_ENABLE_COVERAGE "Code coverage" OFF)

option(${PROJECT_NAME}_DOC "Generate documentation using Doxygen" OFF)
option(${PROJECT_NAME}_DOXYGEN_SEARCH_PATHS "Additional doxygen search paths" "")
option(${PROJECT_NAME}_GRAPHVIZ_BIN_PATHS "Graphviz binary paths" "")

# ---- Include guards ----

if(PROJECT_SOURCE_DIR STREQUAL PROJECT_BINARY_DIR)
  message(
    FATAL_ERROR
      "In-source builds not allowed. Please make a new directory (called a build directory) and run CMake from there."
  )
endif()

# ---- Add dependencies via CPM ----
# see https://github.com/TheLartians/CPM.cmake for more info

include(cmake/CPM.cmake)

CPMAddPackage("gh:MarkRakhmatov/base32#a31666a2fc0ea90ffe67f3344f1577b1b1e742cb") # v0.1.5

CPMAddPackage(
  NAME openssl-cmake
  GITHUB_REPOSITORY "jimmy-park/openssl-cmake"
  GIT_TAG 3.6.0
  OPTIONS "OPENSSL_CONFIGURE_OPTIONS no-shared\\\\;no-tests" "OPENSSL_CONFIGURE_VERBOSE ON"
)

# Set default visibility to hidden for all targets
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN YES)

# ---- Add source files ----

# Note: globbing sources is considered bad practice as CMake's generators may not detect new files
# automatically. Keep that in mind when changing files, or explicitly mention them here.
file(GLOB_RECURSE headers CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/include/*.hpp")
file(GLOB_RECURSE sources CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp")

# ---- Create static library ----

add_library(${PROJECT_NAME} STATIC ${headers} ${sources})

set_property(TARGET ${PROJECT_NAME} PROPERTY CXX_STANDARD 23)
set_property(TARGET ${PROJECT_NAME} PROPERTY CXX_STANDARD_REQUIRED ON)

# being a cross-platform target, we enforce standards conformance on MSVC
target_compile_options(${PROJECT_NAME} PUBLIC "$<$<COMPILE_LANG_AND_ID:CXX,MSVC>:/permissive->")

# enable compiler warnings
if(NOT TEST_INSTALLED_VERSION)
  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" OR CMAKE_CXX_COMPILER_ID MATCHES "GNU")
    target_compile_options(${PROJECT_NAME} PRIVATE -Wall -Wpedantic -Wextra -Werror)
  elseif(MSVC)
    target_compile_options(${PROJECT_NAME} PRIVATE /W4 /WX)
  endif()
endif()

# Link dependencies
target_link_libraries(
  ${PROJECT_NAME}
  PRIVATE OpenSSL::SSL OpenSSL::Crypto
  PUBLIC base32::base32
)

target_include_directories(
  ${PROJECT_NAME} PUBLIC $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
                         $<INSTALL_INTERFACE:include/${PROJECT_NAME}-${PROJECT_VERSION}>
)

# ---- Static analisys ----

if(${PROJECT_NAME}_ENABLE_CODE_ANALYSIS)
  if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    message(STATUS "Clang compiler detected. Integrating clang-tidy")
    set_target_properties(${PROJECT_NAME} PROPERTIES CXX_CLANG_TIDY "clang-tidy")
  else()
    message(STATUS "Integrating Cppcheck")
    find_program(CPPCHECK_EXECUTABLE NAMES cppcheck REQUIRED)
    set_target_properties(
      ${PROJECT_NAME}
      PROPERTIES
        CXX_CPPCHECK ${CPPCHECK_EXECUTABLE};
        --std=c++${CMAKE_CXX_STANDARD};--enable=all;--Error-exitcode=10;--suppressions-list=${PROJECT_SOURCE_DIR}/cppcheck.supp;
    )
  endif()
endif()

# ---- code coverage ----
if(${PROJECT_NAME}_ENABLE_COVERAGE)
  message(STATUS "${PROJECT_NAME}_ENABLE_COVERAGE ON, compiler: ${CMAKE_CXX_COMPILER_ID}")
  if(CMAKE_CXX_COMPILER_ID MATCHES "GNU" OR CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(STATUS "Add coverage options for ${CMAKE_CXX_COMPILER_ID}")
    target_compile_options(${PROJECT_NAME} PUBLIC --coverage -O0 -g)
    target_link_libraries(${PROJECT_NAME} PUBLIC --coverage)
  endif()
endif()

# Don't even look at tests if we're not top level
if(NOT PROJECT_IS_TOP_LEVEL)
  return()
endif()

# ---- Tests ----

if(${PROJECT_NAME}_BUILD_TESTS)
  add_subdirectory(test)
endif()

# ---- FuzzTests ----

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang" AND ${PROJECT_NAME}_BUILD_FUZZ_TESTS)
  target_compile_options(
    ${PROJECT_NAME}
    PUBLIC -g
           -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
           -UNDEBUG
           -fsanitize-coverage=inline-8bit-counters
           -fsanitize-coverage=trace-cmp
           -fsanitize=address
           -DADDRESS_SANITIZER
  )
  target_link_libraries(${PROJECT_NAME} PUBLIC -fsanitize=address)
  add_subdirectory(fuzz_test)
endif()

# Generate documentation
if(${PROJECT_NAME}_DOC)
  message(STATUS "${PROJECT_NAME}_DOC ON, generating documentation")

  if(${PROJECT_NAME}_DOXYGEN_SEARCH_PATHS)
    find_program(
      DOXYGEN_EXECUTABLE doxygen NO_SYSTEM_ENVIRONMENT_PATH NO_DEFAULT_PATH
      PATHS "${${PROJECT_NAME}_DOXYGEN_SEARCH_PATHS}"
    )
  endif()

  if(NOT DOXYGEN_EXECUTABLE)
    message(STATUS "DOXYGEN_EXECUTABLE not found in: ${${PROJECT_NAME}_DOXYGEN_SEARCH_PATHS}")
    message(STATUS "Fallback to system paths search")
    find_program(DOXYGEN_EXECUTABLE doxygen)

    if(NOT DOXYGEN_EXECUTABLE)
      message(WARNING "DOXYGEN_EXECUTABLE not found")
      return()
    endif()
  endif()

  message(STATUS "DOXYGEN_EXECUTABLE found: ${DOXYGEN_EXECUTABLE}")

  execute_process(
    COMMAND git describe --abbrev=0 --tags
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    OUTPUT_VARIABLE GIT_LATEST_TAG
    OUTPUT_STRIP_TRAILING_WHITESPACE
  )

  message(STATUS "Latest git tag of ${PROJECT_NAME}: ${${PROJECT_NAME}_GIT_LATEST_TAG}")

  include(FetchContent)
  FetchContent_Declare(
    doxygen-awesome-css
    URL https://github.com/jothepro/doxygen-awesome-css/archive/refs/heads/main.zip
  )
  FetchContent_MakeAvailable(doxygen-awesome-css)

  # Save the location the files were cloned into This allows us to get the path to
  # doxygen-awesome.css
  FetchContent_GetProperties(doxygen-awesome-css SOURCE_DIR AWESOME_CSS_DIR)

  set(DOXYGEN_INPUT "${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_SOURCE_DIR}/include")
  set(DOXYGEN_OUTPUT_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/doc)
  set(DOXYGEN_DOT_PATH "${${PROJECT_NAME}_GRAPHVIZ_BIN_PATHS}")

  set(DOXYFILE_IN ${CMAKE_CURRENT_SOURCE_DIR}/doc/Doxyfile.in)
  set(DOXYFILE_OUT ${CMAKE_CURRENT_BINARY_DIR}/Doxyfile)
  configure_file(${DOXYFILE_IN} ${DOXYFILE_OUT} @ONLY)

  # Generate the Doxyfile
  add_custom_target(
    doxydocs ALL # 'ALL' makes it part of the default build
    COMMAND ${DOXYGEN_EXECUTABLE}
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
    COMMENT "Generating doxygen docs"
  )
endif()

# ---- Create an installable target ----
# this allows users to install and find the library via `find_package()`.

include(GNUInstallDirs)

set(INSTALL_TARGETS ${PROJECT_NAME} base32)

install(
  TARGETS ${INSTALL_TARGETS}
  DESTINATION lib
  EXPORT ${PROJECT_NAME}Targets
  INCLUDES
  DESTINATION include/${PROJECT_NAME}
)

if(${PROJECT_NAME}_DOC)
  install(
    DIRECTORY ${DOXYGEN_OUTPUT_DIRECTORY}/
    DESTINATION doc/
    COMPONENT Documentation
  )
endif()

install(DIRECTORY include/${PROJECT_NAME} DESTINATION include)

install(
  EXPORT ${PROJECT_NAME}Targets
  NAMESPACE ${PROJECT_NAME}::
  DESTINATION lib/cmake/${PROJECT_NAME}
)

include(CMakePackageConfigHelpers)
configure_package_config_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/Config.cmake.in
  "${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}Config.cmake"
  INSTALL_DESTINATION "lib/cmake/${PROJECT_NAME}"
  NO_SET_AND_CHECK_MACRO NO_CHECK_REQUIRED_COMPONENTS_MACRO
)
write_basic_package_version_file(
  ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}ConfigVersion.cmake COMPATIBILITY ExactVersion
)

install(FILES ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}Config.cmake
              ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}ConfigVersion.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/${PROJECT_NAME}
)

export(
  TARGETS ${INSTALL_TARGETS}
  NAMESPACE ${PROJECT_NAME}::
  FILE "${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}Targets.cmake"
)

# ---- Package project ----
# Experience shows that explicit package naming can help make it easier to sort out potential ABI
# related issues before they start, while helping you track a build to a specific GIT SHA
execute_process(
  COMMAND git rev-parse --short HEAD
  WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
  OUTPUT_VARIABLE GIT_SHORT_SHA
  OUTPUT_STRIP_TRAILING_WHITESPACE
)

set(CPACK_PACKAGE_FILE_NAME
    "${CMAKE_PROJECT_NAME}-${CMAKE_PROJECT_VERSION}-${GIT_SHORT_SHA}-${CMAKE_SYSTEM_NAME}-${CMAKE_BUILD_TYPE}-${CMAKE_CXX_COMPILER_ID}-${CMAKE_CXX_COMPILER_VERSION}"
)

include(CPack)
