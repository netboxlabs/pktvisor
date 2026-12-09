/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

#pragma once

#include <filesystem>
#include <fstream>
#include <memory>
#include <random>
#include <stdexcept>
#include <string>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

namespace visor::test {

// A throwaway certificate authority, and the certificates it issues, as PEM files in a temporary directory that is
// removed with it. Tests make their certificates when they run, so none expires and no private key is committed.
class TestPki
{
    struct Free {
        void operator()(EVP_PKEY *key) const
        {
            EVP_PKEY_free(key);
        }
        void operator()(X509 *cert) const
        {
            X509_free(cert);
        }
        void operator()(X509_EXTENSION *ext) const
        {
            X509_EXTENSION_free(ext);
        }
        void operator()(BIO *bio) const
        {
            BIO_free_all(bio);
        }
        void operator()(X509_CRL *crl) const
        {
            X509_CRL_free(crl);
        }
        void operator()(ASN1_TIME *time) const
        {
            ASN1_TIME_free(time);
        }
    };
    using Key = std::unique_ptr<EVP_PKEY, Free>;
    using Cert = std::unique_ptr<X509, Free>;

    std::filesystem::path _dir;
    Key _ca_key;
    Cert _ca_cert;
    long _serial{1};

    static void check(bool ok, const char *what)
    {
        if (!ok) {
            throw std::runtime_error(std::string("test PKI: ") + what);
        }
    }

    static Key make_key()
    {
        Key key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
        check(key != nullptr, "cannot make a key");
        return key;
    }

    static void add_extension(X509 *cert, X509 *issuer, int nid, const std::string &value)
    {
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
        std::unique_ptr<X509_EXTENSION, Free> ext(X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str()));
        check(ext && X509_add_ext(cert, ext.get(), -1) == 1, "cannot add an extension");
    }

    // a certificate for key, named common_name, that issuer signs with issuer_key; a null issuer signs it itself
    Cert make_cert(EVP_PKEY *key, const std::string &common_name, X509 *issuer, EVP_PKEY *issuer_key)
    {
        Cert cert(X509_new());
        check(cert != nullptr, "cannot make a certificate");
        X509_set_version(cert.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), _serial++);
        X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600);
        X509_gmtime_adj(X509_getm_notAfter(cert.get()), 86400);
        X509_set_pubkey(cert.get(), key);
        auto name = X509_get_subject_name(cert.get());
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>(common_name.c_str()), -1, -1, 0);
        X509_set_issuer_name(cert.get(), issuer ? X509_get_subject_name(issuer) : name);
        return cert;
    }

    void write_key(const std::filesystem::path &path, EVP_PKEY *key) const
    {
        std::unique_ptr<BIO, Free> bio(BIO_new_file(path.string().c_str(), "w"));
        check(bio && PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr) == 1, "cannot write a key");
    }

    void write_cert(const std::filesystem::path &path, X509 *cert) const
    {
        std::unique_ptr<BIO, Free> bio(BIO_new_file(path.string().c_str(), "w"));
        check(bio && PEM_write_bio_X509(bio.get(), cert) == 1, "cannot write a certificate");
    }

public:
    struct Identity {
        std::string cert;
        std::string key;
    };

    TestPki()
    {
        std::random_device random;
        _dir = std::filesystem::temp_directory_path() / ("visor-test-pki-" + std::to_string(random()) + std::to_string(random()));
        std::filesystem::create_directories(_dir);
        _ca_key = make_key();
        _ca_cert = make_cert(_ca_key.get(), "visor test CA", nullptr, nullptr);
        add_extension(_ca_cert.get(), _ca_cert.get(), NID_basic_constraints, "critical,CA:TRUE");
        add_extension(_ca_cert.get(), _ca_cert.get(), NID_key_usage, "critical,keyCertSign,cRLSign");
        add_extension(_ca_cert.get(), _ca_cert.get(), NID_subject_key_identifier, "hash");
        check(X509_sign(_ca_cert.get(), _ca_key.get(), EVP_sha256()) > 0, "cannot sign the CA certificate");
        write_cert(_dir / "ca.pem", _ca_cert.get());
    }

    ~TestPki()
    {
        std::error_code ignored;
        std::filesystem::remove_all(_dir, ignored);
    }

    TestPki(const TestPki &) = delete;
    TestPki &operator=(const TestPki &) = delete;

    // the CA certificate's file
    std::string ca() const
    {
        return (_dir / "ca.pem").string();
    }

    // a path in the directory, for a file that does not exist
    std::string path(const std::string &name) const
    {
        return (_dir / name).string();
    }

    // writes content to a file in the directory and returns its path
    std::string write(const std::string &name, const std::string &content) const
    {
        std::ofstream(_dir / name) << content;
        return path(name);
    }

    // an RSA key, where the CA issues EC ones, and its path
    std::string write_rsa_key(const std::string &name) const
    {
        Key key(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(2048)));
        check(key != nullptr, "cannot make an RSA key");
        write_key(_dir / name, key.get());
        return path(name);
    }

    // a revocation list the CA signs, which holds no certificate, and its path
    std::string write_crl(const std::string &name) const
    {
        std::unique_ptr<X509_CRL, Free> crl(X509_CRL_new());
        std::unique_ptr<ASN1_TIME, Free> time(ASN1_TIME_new());
        check(crl && time, "cannot make a revocation list");
        X509_CRL_set_version(crl.get(), 1);
        X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(_ca_cert.get()));
        X509_gmtime_adj(time.get(), 0);
        X509_CRL_set1_lastUpdate(crl.get(), time.get());
        X509_gmtime_adj(time.get(), 86400);
        X509_CRL_set1_nextUpdate(crl.get(), time.get());
        check(X509_CRL_sign(crl.get(), _ca_key.get(), EVP_sha256()) > 0, "cannot sign the revocation list");
        std::unique_ptr<BIO, Free> bio(BIO_new_file((_dir / name).string().c_str(), "w"));
        check(bio && PEM_write_bio_X509_CRL(bio.get(), crl.get()) == 1, "cannot write the revocation list");
        return path(name);
    }

    // a certificate the CA signs for subject_alt_name, such as "IP:127.0.0.1" or "DNS:collector.test", and its key
    Identity issue(const std::string &name, const std::string &subject_alt_name)
    {
        auto key = make_key();
        auto cert = make_cert(key.get(), name, _ca_cert.get(), _ca_key.get());
        add_extension(cert.get(), _ca_cert.get(), NID_basic_constraints, "CA:FALSE");
        add_extension(cert.get(), _ca_cert.get(), NID_ext_key_usage, "serverAuth,clientAuth");
        add_extension(cert.get(), _ca_cert.get(), NID_subject_alt_name, subject_alt_name);
        add_extension(cert.get(), _ca_cert.get(), NID_authority_key_identifier, "keyid");
        check(X509_sign(cert.get(), _ca_key.get(), EVP_sha256()) > 0, "cannot sign a certificate");
        Identity identity{path(name + ".pem"), path(name + "-key.pem")};
        write_cert(identity.cert, cert.get());
        write_key(identity.key, key.get());
        return identity;
    }
};

}
