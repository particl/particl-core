// Copyright (c) 2017-2026 The Particl Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <test/util/setup_common.h>
#include <test/util/random.h>

#include <smsg/smessage.h>
#include <net.h>
#include <xxhash/xxhash.h>
#include <smsg/crypter.h>
#include <crypto/hmac_sha256.h>
#include <crypto/sha512.h>
#include <secp256k1.h>
#include <secp256k1_ecdh.h>
#ifdef ENABLE_WALLET
#include <wallet/hdwallet.h>
#include <wallet/test/util.h>
#endif

#include <boost/test/unit_test.hpp>

#include <functional>

struct SmsgTestingSetup : public TestingSetup {
    SmsgTestingSetup() : TestingSetup(ChainType::MAIN, {}, true, true, true /* fParticlMode */) {
        smsgModule.m_node = &m_node;
    }
};
BOOST_FIXTURE_TEST_SUITE(smsg_tests, SmsgTestingSetup)

const std::string sTestMessage = "A short test message 0123456789 !@#$%^&*()_+-=";

BOOST_AUTO_TEST_CASE(smsg_test_xxhash)
{
    XXH32_state_t *state = XXH32_createState();
    XXH32_reset(state, 1);
    XXH32_update(state, sTestMessage.data(), sTestMessage.length());
    uint32_t hash_new = XXH32_digest(state);
    BOOST_CHECK(hash_new == 474992878);
    XXH32_freeState(state);
}

BOOST_AUTO_TEST_CASE(smsg_test_ckeyId_inits_null)
{
    CKeyID k;
    BOOST_CHECK(k.IsNull());
}

BOOST_AUTO_TEST_CASE(smsg_test_encryption)
{
    CKey key_e;
    uint8_t iv[16];
    std::vector<unsigned char, secure_allocator<unsigned char>> key_data(32);
    std::vector<unsigned char> plaintext, ciphertext;
    SecMsgCrypter crypter;
    InsecureNewKey(key_e, true);
    InsecureRandBytes(iv, sizeof(iv));
    memcpy(key_data.data(), key_e.data(), 32);
    crypter.SetKey(key_data, iv);
    plaintext.resize(1);
    plaintext[0] = 'a';

    crypter.Encrypt(plaintext.data(), plaintext.size(), ciphertext);
    BOOST_CHECK(ciphertext.size() == smsg::SMSG_MIN_CIPERTEXT_SIZE);
    crypter.Decrypt(ciphertext.data(), ciphertext.size(), plaintext);
    BOOST_CHECK(plaintext.size() == 1);
}

#ifdef ENABLE_WALLET

void CheckValid(smsg::SecureMessage &smsg, CKeyID &kFrom, CKeyID &kTo, bool expect_pass)
{
    int rv = 0;
    BOOST_CHECK(0 == smsgModule.Encrypt(smsg, kFrom, kTo, sTestMessage));
    BOOST_CHECK(0 == smsgModule.SetHash(&smsg, smsg.pPayload, smsg.nPayload));
    if (expect_pass) {
        BOOST_CHECK_MESSAGE(0 == (rv = smsgModule.Validate(&smsg, smsg.pPayload, smsg.nPayload)), "Validate failed " << rv);
    } else {
        BOOST_CHECK_MESSAGE(0 != (rv = smsgModule.Validate(&smsg, smsg.pPayload, smsg.nPayload)), "Validate passed " << rv);
    }

    // Reset
    delete[] smsg.pPayload;
    smsg.pPayload = nullptr;
    smsg.nPayload = 0;
}

//! Decrypts a message with the recipient's key, changes its plaintext and encrypts it again under a new 2.3 mac, as the recipient could
static void Rewrap(smsg::SecureMessage &smsg, const CKey &key_to, const std::function<void(std::vector<uint8_t> &)> &change)
{
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    secp256k1_pubkey R;
    uint8_t P[32];
    const bool shared = secp256k1_ec_pubkey_parse(ctx, &R, smsg.cpkR, 33) &&
        secp256k1_ecdh(ctx, P, &R, UCharCast(key_to.begin()), nullptr, nullptr);
    secp256k1_context_destroy(ctx);
    BOOST_REQUIRE(shared);
    uint8_t hashed[64];
    CSHA512().Write(P, 32).Finalize(hashed);
    std::vector<uint8_t, secure_allocator<uint8_t>> key_e(hashed, hashed + 32);
    SecMsgCrypter crypter;
    crypter.SetKey(key_e, smsg.iv);
    std::vector<uint8_t> plaintext, ciphertext;
    BOOST_REQUIRE(crypter.Decrypt(smsg.pPayload, smsg.nPayload, plaintext));
    change(plaintext);
    BOOST_REQUIRE(crypter.Encrypt(plaintext.data(), plaintext.size(), ciphertext));
    delete[] smsg.pPayload;
    smsg.pPayload = new uint8_t[ciphertext.size()];
    memcpy(smsg.pPayload, ciphertext.data(), ciphertext.size());
    smsg.nPayload = ciphertext.size();
    uint8_t header[smsg::SMSG_HDR_LEN];
    smsg.WriteHeader(header);
    CHMAC_SHA256(hashed + 32, 32).Write(header + 8, 64).Write(header + 104, 4).Write(ciphertext.data(), ciphertext.size()).Finalize(smsg.mac);
}

//! s becomes n - s, the other s that verifies with the same r
static void NegateS(uint8_t *s)
{
    static const uint8_t order[32] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41};
    int borrow = 0;
    for (int i = 31; i >= 0; --i) {
        const int d = order[i] - s[i] - borrow;
        borrow = d < 0 ? 1 : 0;
        s[i] = static_cast<uint8_t>(d + 256 * borrow);
    }
}

BOOST_AUTO_TEST_CASE(smsg_test)
{
    SeedInsecureRand();

    int rv = 0;
    const int nKeys = 12;
    auto chain = interfaces::MakeChain(m_node);
    std::shared_ptr<CHDWallet> wallet = std::make_shared<CHDWallet>(chain.get(), "", CreateMockableWalletDatabase());
    std::vector<CKey> keyOwn(nKeys);
    for (int i = 0; i < nKeys; i++) {
        InsecureNewKey(keyOwn[i], true);
        auto spk_man = wallet->GetOrCreateLegacyScriptPubKeyMan();
        assert(spk_man);
        spk_man->AddKey(keyOwn[i]);
    }

    std::vector<CKey> keyRemote(nKeys);
    for (int i = 0; i < nKeys; i++) {
        InsecureNewKey(keyRemote[i], true);
        auto spk_man = wallet->GetOrCreateLegacyScriptPubKeyMan();
        assert(spk_man);
        LOCK(spk_man->cs_KeyStore);
        spk_man->AddKey(keyRemote[i]); // Need pubkey
    }

    std::vector<std::shared_ptr<CWallet> > temp_vpwallets;
    BOOST_CHECK(true == smsgModule.Start(wallet, temp_vpwallets, false));

    smsg::SecureMessage smsg;
    smsg.m_ttl = 1;
    CKeyID kFrom = keyOwn[0].GetPubKey().GetID();
    CKeyID kTo = keyRemote[0].GetPubKey().GetID();
    CheckValid(smsg, kFrom, kTo, false);
    smsg.m_ttl = smsg::SMSG_MAX_FREE_TTL + 1;
    CheckValid(smsg, kFrom, kTo, false);
    smsg.m_ttl = smsg::SMSG_MAX_FREE_TTL;
    CheckValid(smsg, kFrom, kTo, true);
    smsg.m_ttl = smsg::SMSG_MIN_TTL;
    CheckValid(smsg, kFrom, kTo, true);

    CKeyID idNull;
    for (int i = 0; i < nKeys; i++) {
        smsg::SecureMessage smsg;
        smsg::MessageData msg;
        smsg.m_ttl = 1 * smsg::SMSG_SECONDS_IN_DAY;
        CKeyID kFrom = keyOwn[i].GetPubKey().GetID();
        CKeyID kTo = keyRemote[i].GetPubKey().GetID();
        CKeyID kFail = keyRemote[(i+1) % nKeys].GetPubKey().GetID();
        std::string sAddrFrom = EncodeDestination(PKHash(kFrom));
        std::string sAddrTo = EncodeDestination(PKHash(kTo));
        std::string sAddrFail = EncodeDestination(PKHash(kFail));

        bool fSendAnonymous = rand() % 3 == 0;

        BOOST_CHECK_MESSAGE(0 == (rv = smsgModule.Encrypt(smsg, fSendAnonymous ? idNull : kFrom, kTo, sTestMessage)), "SecureMsgEncrypt " << rv);

        BOOST_CHECK_MESSAGE(0 == (rv = smsgModule.SetHash(&smsg, smsg.pPayload, smsg.nPayload)), "SecureMsgSetHash " << rv);

        BOOST_CHECK_MESSAGE(0 == (rv = smsgModule.Validate(&smsg, smsg.pPayload, smsg.nPayload)), "SecureMsgValidate " << rv);

        BOOST_CHECK_MESSAGE(0 == (rv = smsgModule.Decrypt(false, kTo, smsg, msg)), "SecureMsgDecrypt " << rv);

        BOOST_CHECK(msg.vchMessage.size()-1 == sTestMessage.size()
            && 0 == memcmp(&msg.vchMessage[0], sTestMessage.data(), msg.vchMessage.size()-1));

        rv = smsgModule.Decrypt(false, kFail, smsg, msg);
        BOOST_CHECK_MESSAGE(smsg::SMSG_MAC_MISMATCH == rv, "SecureMsgDecrypt " << smsg::GetString(rv));
    }

    {
        // Over 128 bytes, so every case below compresses it
        std::string sLongMessage;
        for (int i = 0; i < 10; i++) {
            sLongMessage += sTestMessage;
        }
        CKeyID kFrom = keyOwn[0].GetPubKey().GetID();
        CKeyID kTo = keyRemote[0].GetPubKey().GetID();
        struct CompressCase {
            bool anon;
            int payload_format_version;
            int compression;
        };
        for (const auto &c : {CompressCase{false, 0, -1}, CompressCase{true, 0, -1}, CompressCase{false, 2, 1}, CompressCase{false, 2, 2}}) {
            smsg::SecureMessage smsg;
            smsg::MessageData msg;
            smsg.m_ttl = 1 * smsg::SMSG_SECONDS_IN_DAY;
            smsg::SendOptions opts;
            opts.payload_format_version = c.payload_format_version;
            opts.compression = c.compression;
            BOOST_CHECK_MESSAGE(0 == (rv = smsgModule.Encrypt(smsg, c.anon ? idNull : kFrom, kTo, sLongMessage, opts)), "SecureMsgEncrypt " << rv);
            BOOST_CHECK(smsg.nPayload < sLongMessage.size());
            BOOST_CHECK_MESSAGE(0 == (rv = smsgModule.Decrypt(false, kTo, smsg, msg)), "SecureMsgDecrypt " << rv);
            // Payload format 2 has no trailing null
            const size_t len_null = c.payload_format_version < 2 ? 1 : 0;
            BOOST_CHECK(msg.vchMessage.size() - len_null == sLongMessage.size()
                && 0 == memcmp(&msg.vchMessage[0], sLongMessage.data(), sLongMessage.size()));
        }
    }

    {
        CKeyID kFrom = keyOwn[0].GetPubKey().GetID();
        CKeyID kTo = keyRemote[0].GetPubKey().GetID();
        CKeyID kFail = keyRemote[1].GetPubKey().GetID();
        smsg::SendOptions opts;
        opts.header_signed = true;
        const auto make = [&](smsg::SecureMessage &smsg) {
            smsg.m_ttl = 1 * smsg::SMSG_SECONDS_IN_DAY;
            BOOST_REQUIRE(0 == smsgModule.Encrypt(smsg, kFrom, kTo, sTestMessage, opts));
        };
        {
            smsg::SecureMessage smsg;
            smsg.m_ttl = 1 * smsg::SMSG_SECONDS_IN_DAY;
            BOOST_CHECK(smsg::SMSG_UNKNOWN_VERSION == smsgModule.Encrypt(smsg, idNull, kTo, sTestMessage, opts));
        }
        {
            smsg::SecureMessage smsg;
            smsg::MessageData msg;
            make(smsg);
            BOOST_CHECK(smsg.version[0] == 2 && smsg.version[1] == 3);
            BOOST_CHECK_MESSAGE(0 == (rv = smsgModule.Decrypt(false, kTo, smsg, msg)), "SecureMsgDecrypt " << rv);
            BOOST_CHECK(msg.vchMessage.size() == sTestMessage.size()
                && 0 == memcmp(msg.vchMessage.data(), sTestMessage.data(), sTestMessage.size()));
            BOOST_CHECK(smsg::SMSG_MAC_MISMATCH == smsgModule.Decrypt(false, kFail, smsg, msg));
            smsg.m_ttl += 1;
            BOOST_CHECK(smsg::SMSG_MAC_MISMATCH == smsgModule.Decrypt(false, kTo, smsg, msg));
            smsg.m_ttl -= 1;
            smsg.version[1] = 1;
            BOOST_CHECK(smsg::SMSG_MAC_MISMATCH == smsgModule.Decrypt(false, kTo, smsg, msg));
        }
        // Plaintext from offset 22: the recovery byte, r, s, the length, then the message
        const std::vector<std::pair<std::string, std::function<void(std::vector<uint8_t> &)>>> variants{
            {"recovery byte + 8", [](std::vector<uint8_t> &p) { p[22] += 8; }},
            {"high s", [](std::vector<uint8_t> &p) { p[22] = 31 + ((p[22] - 31) ^ 1); NegateS(&p[55]); }},
            {"byte past the length", [](std::vector<uint8_t> &p) { p.push_back(0); }},
            {"compression flag", [](std::vector<uint8_t> &p) { p[1] = 2; }},
        };
        for (const auto &variant : variants) {
            smsg::SecureMessage smsg;
            smsg::MessageData msg;
            make(smsg);
            Rewrap(smsg, keyRemote[0], [](std::vector<uint8_t> &) {});
            BOOST_CHECK_MESSAGE(0 == (rv = smsgModule.Decrypt(false, kTo, smsg, msg)), "Rewrapped unchanged " << rv);
            Rewrap(smsg, keyRemote[0], variant.second);
            BOOST_CHECK_MESSAGE(0 != smsgModule.Decrypt(false, kTo, smsg, msg), "Accepted: " << variant.first);
        }
    }

    smsgModule.Shutdown();
}
#endif

BOOST_AUTO_TEST_SUITE_END()
