from conan import ConanFile
from conan.tools.cmake import CMake, CMakeToolchain, cmake_layout


class Pktvisor(ConanFile):
    settings = "os", "compiler", "build_type", "arch"
    generators = "CMakeToolchain", "CMakeDeps"

    def requirements(self):
        self.requires("catch2/3.16.1")
        self.requires("cpp-httplib/0.65.0")
        self.requires("docopt.cpp/0.6.3")
        self.requires("fast-cpp-csv-parser/cci.20240102")
        self.requires("json-schema-validator/2.4.1")
        self.requires("libmaxminddb/1.12.2")
        self.requires("nlohmann_json/3.12.0", force=True)
        self.requires("openssl/3.5.10")
        if self.settings.os != "Windows":
            self.requires("libpcap/1.10.6", force=True)
        else:
            self.requires("npcap/1.86", force=True)
        self.requires("opentelemetry-cpp/1.26.0")
        self.requires("pcapplusplus/25.05")
        # opentelemetry-cpp's recipe accepts protobuf below 7 only. Drop force once it accepts 7.
        self.requires("protobuf/7.36.2", force=True)
        self.requires("re2/20251105")
        self.requires("sigslot/1.2.3")
        self.requires("spdlog/1.17.0")
        self.requires("uvw/3.4.0")
        self.requires("yaml-cpp/0.9.0")
        self.requires("robin-hood-hashing/3.11.5")
        self.requires("libcurl/8.24.0")
        self.requires("libnghttp2/1.72.0")
        if (
            "libc" not in self.settings.compiler.fields
            or self.settings.compiler.libc != "musl"
        ):
            self.requires("sentry-crashpad/0.17.6")

    def configure(self):
        self.options["libcurl"].with_nghttp2 = True
        # A cross build (aarch64 here) finds no CA bundle to bake in, so curl would trust nothing.
        # Without a bundle, fall back to OpenSSL's default paths (or SSL_CERT_FILE/SSL_CERT_DIR).
        self.options["libcurl"].with_ca_fallback = True
        self.options["cpp-httplib"].use_non_blocking_getaddrinfo = False

    def build_requirements(self):
        self.tool_requires("protobuf/7.36.2")

    def layout(self):
        cmake_layout(self)
