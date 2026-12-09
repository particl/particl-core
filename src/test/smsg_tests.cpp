// Copyright (c) 2017-2026 The Particl Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <test/util/setup_common.h>

#include <arith_uint256.h>
#include <chainparams.h>
#include <net.h>
#include <tinyformat.h>
#include <smsg/smessage.h>
#include <xxhash/xxhash.h>
#include <smsg/crypter.h>
#include <crypto/hmac_sha256.h>
#include <crypto/sha512.h>
#include <secp256k1.h>
#include <secp256k1_ecdh.h>
#include <shutdown.h>
#ifdef ENABLE_WALLET
#include <wallet/hdwallet.h>
#endif

#include <boost/test/unit_test.hpp>

#include <functional>
#include <set>
#include <vector>

struct SmsgTestingSetup : public TestingSetup {
    SmsgTestingSetup() : TestingSetup(CBaseChainParams::MAIN, {}, true) {
        smsgModule.m_node = &m_node;
    }
    ~SmsgTestingSetup() {
        smsgModule.m_node = nullptr;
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

BOOST_AUTO_TEST_CASE(smsg_test_adjust_difficulty)
{
    const bool was_enabled = smsg::fSecMsgEnabled;
    smsg::fSecMsgEnabled = true;
    const int64_t bucket_time = 1800000000 - 1800000000 % smsg::SMSG_BUCKET_LEN;
    const int64_t prev_bucket_time = bucket_time - smsg::SMSG_BUCKET_LEN;
    const int64_t now = bucket_time + 1;
    smsgModule.buckets.clear();

    // Neither bucket exists: both count as holding few messages
    BOOST_CHECK_EQUAL(smsgModule.AdjustDifficulty(now), 20000);
    smsgModule.buckets[bucket_time].nActive = 300;
    BOOST_CHECK_EQUAL(smsgModule.AdjustDifficulty(now), 10000);
    smsgModule.buckets[prev_bucket_time].nActive = 300;
    BOOST_CHECK_EQUAL(smsgModule.AdjustDifficulty(now), 0);
    smsgModule.buckets[bucket_time].nActive = 600;
    BOOST_CHECK_EQUAL(smsgModule.AdjustDifficulty(now), -10000);

    smsgModule.buckets.clear();
    smsg::fSecMsgEnabled = was_enabled;
}

BOOST_AUTO_TEST_CASE(smsg_test_sethash_stops_on_shutdown)
{
    const bool was_enabled = smsg::fSecMsgEnabled;
    smsg::fSecMsgEnabled = true;
    smsg::SecureMessage smsg(false, 1);
    smsg.timestamp = GetTime();
    smsg.nPayload = 32;
    smsg.pPayload = new uint8_t[smsg.nPayload];
    memset(smsg.pPayload, 0, smsg.nPayload);

    BOOST_REQUIRE(InitShutdownState());
    StartShutdown();
    BOOST_CHECK_EQUAL(smsgModule.SetHash(&smsg, smsg.pPayload, smsg.nPayload), smsg::SMSG_SHUTDOWN_DETECTED);
    AbortShutdown();
    BOOST_CHECK_EQUAL(smsgModule.SetHash(&smsg, smsg.pPayload, smsg.nPayload), smsg::SMSG_NO_ERROR);

    smsg::fSecMsgEnabled = was_enabled;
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
    std::shared_ptr<CHDWallet> wallet = std::make_shared<CHDWallet>(chain.get(), "", m_args, CreateDummyWalletDatabase());
    std::vector<CKey> keyOwn(nKeys);
    for (int i = 0; i < nKeys; i++) {
        InsecureNewKey(keyOwn[i], true);
        auto spk_man = wallet->GetOrCreateLegacyScriptPubKeyMan();
        assert(spk_man);
        LOCK(spk_man->cs_KeyStore);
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

BOOST_AUTO_TEST_CASE(smsg_test_difficulty_vote_returns_home)
{
    // AdjustDifficulty's votes for two missing buckets, and for 1151 messages in the current bucket with the previous one missing
    const int quiet{20000}, flood{-10000};
    for (const std::string &chain : {CBaseChainParams::MAIN, CBaseChainParams::REGTEST}) {
        const auto chain_params = CreateChainParams(*m_node.args, chain);
        const Consensus::Params &consensus = chain_params->GetConsensus();
        const uint32_t floor_vote{consensus.smsg_min_difficulty}, max_delta{consensus.smsg_difficulty_max_delta};
        // The most blocks any vote from 1 to the floor needs to settle, from a sweep of every vote
        const int max_blocks{chain == CBaseChainParams::MAIN ? 8224 : 7987};
        const arith_uint256 far_target{arith_uint256{0xffff} << (chain == CBaseChainParams::MAIN ? 200 : 216)};
        const uint32_t far_compact{far_target.GetCompact()};

        auto vote = [&](uint32_t last, uint32_t target, int adjust, uint32_t max_difficulty) {
            const uint32_t next{smsg::GetNextDifficultyVote(consensus, last, target, adjust, max_difficulty)};
            // The bounds ConnectBlock enforces on a vote
            BOOST_REQUIRE(next >= 1 && next <= floor_vote);
            BOOST_REQUIRE((next > last ? next - last : last - next) <= max_delta);
            return next;
        };
        auto sendable = [&](uint32_t compact) {
            arith_uint256 target;
            target.SetCompact(compact - max_delta);
            return target != 0 && !smsg::SendWorkAboveLimit(consensus, 127, target);
        };
        auto reaches_floor = [&](uint32_t compact) {
            std::set<uint32_t> seen;
            for (int i = 0; i <= max_blocks; ++i) {
                if (compact == floor_vote) return true;
                if (!seen.insert(compact).second) return false;
                compact = vote(compact, 0, quiet, 127);
            }
            return false;
        };
        auto settles_sendable = [&](uint32_t &compact, uint32_t target, int adjust) {
            for (int i = 0; i < max_blocks; ++i) {
                const uint32_t next{vote(compact, target, adjust, 127)};
                if (next == compact) {
                    break;
                }
                compact = next;
            }
            bool usable{sendable(compact)};
            for (int i = 0; i < 100; ++i) {
                compact = vote(compact, target, adjust, 127);
                usable = usable && sendable(compact);
            }
            return usable;
        };

        std::vector<uint32_t> starts{1};
        for (const uint32_t exponent : {0x1d, 0x1e, 0x1f}) {
            for (const uint32_t low : {0x000000, 0x000001, 0x00ffff, 0x010000, 0x7fffff, 0x800000, 0x800001, 0x80ffff, 0x810000, 0xffffff}) {
                const uint32_t start{exponent << 24 | low};
                if (start >= 1 && start <= floor_vote) {
                    starts.push_back(start);
                }
            }
        }
        if (chain == CBaseChainParams::MAIN) {
            // Votes released stakers can leave: a two-cycle at 256 times the floor work, and votes on the copy below the sign-bit guard
            for (const uint32_t start : {0x1e0000ff, 0x1dff0100, 0x1e8175ae, 0x1e81007e, 0x1e8075af, 0x1e809463, 0x1e806010}) {
                starts.push_back(start);
            }
        }

        for (const uint32_t start : starts) {
            BOOST_CHECK_MESSAGE(reaches_floor(start), strprintf("%08x quiet", start));

            uint32_t compact{start};
            BOOST_CHECK_MESSAGE(settles_sendable(compact, 0, flood), strprintf("%08x flood", start));
            BOOST_CHECK_MESSAGE(reaches_floor(compact), strprintf("%08x quiet after the flood", start));

            compact = start;
            BOOST_CHECK_MESSAGE(settles_sendable(compact, far_compact, 0), strprintf("%08x target", start));
            BOOST_CHECK_MESSAGE(reaches_floor(compact), strprintf("%08x quiet after the target", start));
        }

        // From the floor the vote hardens toward the target until the next step would pass the cap
        uint32_t compact{floor_vote};
        BOOST_CHECK(settles_sendable(compact, far_compact, 0));
        BOOST_CHECK(compact < floor_vote);
        BOOST_CHECK(!sendable(vote(compact, far_compact, 0, 0)));
    }
}

BOOST_AUTO_TEST_CASE(smsg_test_difficulty_vote_for_target)
{
    for (const std::string &chain : {CBaseChainParams::MAIN, CBaseChainParams::REGTEST}) {
        const auto chain_params = CreateChainParams(*m_node.args, chain);
        const Consensus::Params &consensus = chain_params->GetConsensus();
        const uint32_t floor_vote{consensus.smsg_min_difficulty}, max_delta{consensus.smsg_difficulty_max_delta};
        auto send_target = [&](uint32_t vote) {
            arith_uint256 target;
            target.SetCompact(vote - max_delta);
            return target;
        };
        const arith_uint256 floor_target{send_target(floor_vote)};

        BOOST_CHECK(smsg::GetDifficultyVoteForTarget(consensus, floor_target) == floor_vote);
        BOOST_CHECK(smsg::GetDifficultyVoteForTarget(consensus, floor_target * 2) == floor_vote);

        // Senders under the vote for a target hash to it or to the nearest harder one, and a staker given the vote settles on it
        for (const uint32_t work : {2, 100, 1000}) {
            const arith_uint256 target{floor_target / work};
            const auto vote = smsg::GetDifficultyVoteForTarget(consensus, target);
            BOOST_REQUIRE(vote);
            BOOST_CHECK(send_target(*vote) <= target);
            BOOST_CHECK(send_target(*vote + 1) > target);
            uint32_t compact{floor_vote};
            for (int i = 0; i < 200; ++i) {
                compact = smsg::GetNextDifficultyVote(consensus, compact, *vote, 0, 0);
            }
            BOOST_CHECK_EQUAL(compact, *vote);
        }

        // The hardest vote whose senders' compact is on the same copy of the scale as the floor's
        const uint32_t lowest{((floor_vote - max_delta) & 0xff800000) + 1 + max_delta};
        for (const uint32_t vote : {lowest, lowest + 1, lowest + max_delta, floor_vote - max_delta, floor_vote - 1}) {
            BOOST_CHECK(smsg::GetDifficultyVoteForTarget(consensus, send_target(vote)) == vote);
        }
        BOOST_CHECK(!smsg::GetDifficultyVoteForTarget(consensus, send_target(lowest) - 1));
        BOOST_CHECK(!smsg::GetDifficultyVoteForTarget(consensus, arith_uint256{1}));
    }
}

BOOST_AUTO_TEST_CASE(smsg_test_get_difficulty)
{
    for (const std::string &chain : {CBaseChainParams::MAIN, CBaseChainParams::REGTEST}) {
        const auto chain_params = CreateChainParams(*m_node.args, chain);
        const Consensus::Params &consensus = chain_params->GetConsensus();
        const uint32_t max_delta{consensus.smsg_difficulty_max_delta};
        arith_uint256 floor_target;
        floor_target.SetCompact(consensus.smsg_min_difficulty - max_delta);

        BOOST_CHECK_EQUAL(smsg::GetDifficulty(consensus, consensus.smsg_min_difficulty - max_delta), 1.0);
        for (const uint32_t work : {2, 127}) {
            const auto vote = smsg::GetDifficultyVoteForTarget(consensus, floor_target / work);
            BOOST_REQUIRE(vote);
            BOOST_CHECK_CLOSE(smsg::GetDifficulty(consensus, *vote - max_delta), double(work), 0.01);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
