// Copyright (c) 2014-2016 The ShadowCoin developers
// Copyright (c) 2017-2026 The Particl Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef PARTICL_SMSG_SMESSAGE_H
#define PARTICL_SMSG_SMESSAGE_H

#include <sync.h>
#include <threadinterrupt.h>
#include <key_io.h>
#include <serialize.h>
#include <lz4/lz4.h>
#include <smsg/keystore.h>
#include <interfaces/handler.h>
#include <interfaces/node.h>
#include <util/ui_change_type.h>
#include <smsg/db.h>
#include <smsg/types.h>


#include <atomic>
#include <optional>
#include <boost/signals2/signal.hpp>

class UniValue;
class CDataStream;
namespace wallet {
class CWallet;
class CCoinControl;
} // namespace wallet
class CNode;
class PeerManager;
class ArgsManager;
typedef int64_t NodeId;

extern RecursiveMutex cs_main;

class arith_uint256;
namespace Consensus {
struct Params;
} // namespace Consensus

namespace smsg {

const int SMSG_VERSION = 1;

enum SecureMessageCodes {
    SMSG_NO_ERROR = 0,
    SMSG_GENERAL_ERROR,
    SMSG_UNKNOWN_VERSION,
    SMSG_INVALID_ADDRESS,
    SMSG_INVALID_ADDRESS_FROM,
    SMSG_INVALID_ADDRESS_TO,
    SMSG_INVALID_PUBKEY,
    SMSG_PUBKEY_MISMATCH,
    SMSG_PUBKEY_EXISTS,
    SMSG_PUBKEY_NOT_EXISTS,
    SMSG_KEY_EXISTS,
    SMSG_KEY_NOT_EXISTS,
    SMSG_UNKNOWN_KEY,
    SMSG_UNKNOWN_KEY_FROM,
    SMSG_ALLOCATE_FAILED,
    SMSG_MAC_MISMATCH,
    SMSG_WALLET_UNSET,
    SMSG_WALLET_NO_PUBKEY,
    SMSG_WALLET_NO_KEY,
    SMSG_WALLET_LOCKED,
    SMSG_DISABLED,
    SMSG_UNKNOWN_MESSAGE,
    SMSG_PAYLOAD_OVER_SIZE,
    SMSG_TIME_IN_FUTURE,
    SMSG_TIME_EXPIRED,
    SMSG_INVALID_HASH,
    SMSG_CHECKSUM_MISMATCH,
    SMSG_SHUTDOWN_DETECTED,
    SMSG_MESSAGE_TOO_LONG,
    SMSG_COMPRESS_FAILED,
    SMSG_ENCRYPT_FAILED,
    SMSG_FUND_FAILED,
    SMSG_PURGED_MSG,
    SMSG_FUND_DATA_NOT_FOUND,
    SMSG_BATCH_NOT_INITIALISED,
    SMSG_DUPLICATE_MSG,
    SMSG_PAID_TTL_TOO_SHORT,
    SMSG_DIFFICULTY_ABOVE_LIMIT,
    SMSG_DIFFICULTY_TARGET_ZERO
};

const uint32_t SMSG_HDR_LEN        = 108;               // length of unencrypted header, 4 + 4 + 2 + 1 + 8 + 4 + 16 + 33 + 32 + 4
const uint32_t SMSG_PL_HDR_LEN     = 1+20+65+4;         // length of encrypted header in payload
const uint32_t SMSG_MIN_CIPERTEXT_SIZE = 16;

extern uint32_t SMSG_BUCKET_LEN;                        // seconds
extern uint32_t SMSG_SECONDS_IN_DAY;
extern uint32_t SMSG_MIN_TTL;
extern uint32_t SMSG_MAX_FREE_TTL;
extern uint32_t SMSG_MAX_PAID_TTL;
extern uint32_t SMSG_RETENTION;

const uint32_t SMSG_FREE_MSG_DAYS  = 2;

const uint32_t SMSG_SEND_DELAY     = 2;                 // seconds, SecureMsgSendData will delay this long between firing
const uint32_t SMSG_THREAD_DELAY   = 30;

const uint32_t SMSG_TIME_LEEWAY    = 24;
const uint32_t SMSG_TIME_IGNORE    = 90;                // seconds a peer is ignored for if they fail to deliver messages for a smsgWant
const uint32_t SMSG_DEFAULT_BANTIME = 8 * 60 * 60;
const uint32_t SMSG_DEFAULT_MAXRCV = 4000;

const uint32_t SMSG_MAX_MSG_BYTES  = 24000;             // the user input part
const uint32_t SMSG_MAX_AMSG_BYTES = 512;               // the user input part (ANON)
const uint32_t SMSG_MAX_MSG_BYTES_PAID = 512 * 1024;    // the user input part (Paid)

// Max size of payload worst case compression
const uint32_t SMSG_MAX_MSG_WORST = LZ4_COMPRESSBOUND(SMSG_MAX_MSG_BYTES+SMSG_PL_HDR_LEN);
const uint32_t SMSG_MAX_MSG_WORST_PAID = LZ4_COMPRESSBOUND(SMSG_MAX_MSG_BYTES_PAID+SMSG_PL_HDR_LEN) + 32;  // +32 for funding txid
static_assert(SMSG_MAX_MSG_WORST_PAID >= SMSG_MAX_MSG_BYTES_PAID+SMSG_PL_HDR_LEN, "Bad SMSG_MAX_MSG_WORST_PAID size");

const int32_t ACCEPT_FUNDING_TX_DEPTH = 1;
const int64_t KEEP_FUNDING_TX_DATA = 86400 * 31;
const int64_t PRUNE_FUNDING_TX_DATA = 3600;

static const int MIN_SMSG_PROTO_VERSION = 90010;

extern const std::string STORE_DIR;

#define SMSG_MASK_UNREAD (1 << 0)

class SecMsgStored;

// Inbox db changed, called with lock cs_smsgDB held.
extern boost::signals2::signal<void (SecMsgStored &inboxHdr)> NotifySecMsgInboxChanged;

// Outbox db changed, called with lock cs_smsgDB held.
extern boost::signals2::signal<void (SecMsgStored &outboxHdr)> NotifySecMsgOutboxChanged;

// Wallet unlocked, called after all messages received while locked have been processed.
extern boost::signals2::signal<void ()> NotifySecMsgWalletUnlocked;

inline bool GetFundingTxid(const uint8_t *pPayload, size_t nPayload, uint256 &txid)
{
    if (!pPayload || nPayload < 32) {
        return false;
    }
    memcpy(txid.begin(), pPayload+(nPayload-32), 32);
    return true;
};

class SecureMessage
{
public:
    SecureMessage() {};
    SecureMessage(const unsigned char *bytes) { set(bytes); };
    SecureMessage(bool fPaid, uint32_t ttl)
    {
        if (fPaid) {
            version[0] = 3;
            version[1] = 0;
        }
        m_ttl = ttl;
    };
    ~SecureMessage()
    {
        if (pPayload) {
            delete[] pPayload;
        }
        pPayload = nullptr;
    };

    void SetNull()
    {
        memset(iv, 0, 16);
        memset(cpkR, 0, 33);
        memset(mac, 0, 32);
    };

    bool IsPaidVersion() const
    {
        return version[0] == 3;
    };

    //! 2.3: the signature also covers the header from the version to R and the recipient, the mac every header field but the hash and nonce
    bool IsHeaderSignedVersion() const
    {
        return version[0] == 2 && version[1] == 3;
    };

    bool IsPurged() const
    {
        return version[0] == 0 && version[1] == 0;
    };

    bool GetFundingTxid(uint256 &txid) const
    {
        if (version[0] != 3) {
            return false;
        }
        return smsg::GetFundingTxid(pPayload, nPayload, txid);
    };

    void set(const uint8_t *data)
    {
        size_t ofs = 0;
        uint64_t tmp64;
        uint32_t tmp32;
        memcpy(hash, data + ofs, 4); ofs += 4;
        memcpy(nonce, data + ofs, 4); ofs += 4;
        memcpy(version, data + ofs, 2); ofs += 2;
        flags = *(data + ofs);  ofs += 1;
        memcpy(&tmp64, data + ofs, 8); ofs += 8;
        timestamp = le64toh(tmp64);
        memcpy(&tmp32, data + ofs, 4); ofs += 4;
        m_ttl = le32toh(tmp32);
        memcpy(iv, data + ofs, 16); ofs += 16;
        memcpy(cpkR, data + ofs, 33); ofs += 33;
        memcpy(mac, data + ofs, 32); ofs += 32;
        memcpy(&tmp32, data + ofs, 4); ofs += 4;
        nPayload = le32toh(tmp32);
        pPayload = nullptr;
    };

    void WriteHeader(uint8_t *data) const {
        size_t ofs = 0;
        uint64_t tmp64;
        uint32_t tmp32;
        memcpy(data + ofs, hash, 4); ofs += 4;
        memcpy(data + ofs, nonce, 4); ofs += 4;
        memcpy(data + ofs, version, 2); ofs += 2;
        *(data + ofs) = flags;  ofs += 1;
        tmp64 = htole64(timestamp);
        memcpy(data + ofs, &tmp64, 8); ofs += 8;
        tmp32 = htole32(m_ttl);
        memcpy(data + ofs, &tmp32, 4); ofs += 4;
        memcpy(data + ofs, iv, 16); ofs += 16;
        memcpy(data + ofs, cpkR, 33); ofs += 33;
        memcpy(data + ofs, mac, 32); ofs += 32;
        tmp32 = htole32(nPayload);
        memcpy(data + ofs, &tmp32, 4); ofs += 4;
    }

    uint8_t hash[4] = {0, 0, 0, 0};
    uint8_t nonce[4] = {0, 0, 0, 0};
    uint8_t version[2] = {2, 1};
    uint8_t flags = 0;
    int64_t timestamp = 0;
    uint32_t m_ttl = 0;
    uint8_t iv[16];
    uint8_t cpkR[33];
    uint8_t mac[32];
    uint32_t nPayload = 0;
    uint8_t *pPayload = nullptr;
};

class MessageData
{
// Decrypted SecureMessage data
public:
    int64_t               timestamp;
    std::string           sToAddress;
    std::string           sFromAddress;
    std::vector<uint8_t>  vchMessage; // null terminated plaintext
};

class SecMsgToken
{
public:
    SecMsgToken() {};
    SecMsgToken(int64_t ts, const uint8_t *p, int np, long int o, uint32_t ttl_)
    {
        timestamp = ts;

        if (np < 8) {
            memset(sample, 0, 8);
        } else {
            memcpy(sample, p, 8);
        }
        offset = o;
        ttl = ttl_;
    };

    bool operator <(const SecMsgToken &y) const
    {
        if (timestamp == y.timestamp) {
            return memcmp(sample, y.sample, 8) < 0;
        }
        return timestamp < y.timestamp;
    };

    std::string ToString() const;

    int64_t timestamp;
    uint8_t sample[8];      // first 8 bytes of payload
    int64_t offset;         // offset in file
    int m_changed = 0;      // time changed relative to timestamp
    mutable uint32_t ttl;   // seconds
};

class SecMsgPurged // Purged token marker
{
public:
    SecMsgPurged() {};
    SecMsgPurged(int64_t ts, int64_t tp)
    {
        timestamp = ts;
        memset(sample, 0, 8);
        timepurged = tp;
    };

    bool operator <(const SecMsgPurged &y) const
    {
        if (timestamp == y.timestamp) {
            return memcmp(sample, y.sample, 8) < 0;
        }
        return timestamp < y.timestamp;
    };

    template<typename Stream>
    void Serialize(Stream &s) const
    {
        s << timestamp;
        s.write(AsBytes(Span{(char*)&sample[0], 8}));
        s << timepurged;
    };
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> timestamp;
        s.read(AsWritableBytes(Span{(char*)&sample[0], 8}));
        s >> timepurged;
    };

    int64_t timestamp;
    uint8_t sample[8];
    int64_t timepurged;
};

class SecMsgBucket
{
public:
    SecMsgBucket()
    {
        timeChanged     = 0;
        hash            = 0;
        nLeastTTL       = 0;
        nActive         = 0;
        nLockCount      = 0;
        nLockPeerId     = -1;
        nLockWanted     = 0;
    };

    void hashBucket(int64_t bucket_time);
    size_t CountActive() const;

    int64_t               timeChanged;
    uint32_t              hash;           // token set should get ordered the same on each node
    uint32_t              nLeastTTL;      // lowest ttl in seconds of messages in bucket
    uint32_t              nActive;        // Number of untimedout messages in bucket
    uint32_t              nLockCount;     // set when smsgWant first sent, unset at end of smsgMsg, ticks down in ThreadSecureMsg()
    NodeId                nLockPeerId;    // id of peer that bucket is locked for
    uint32_t              nLockWanted;    // messages asked of that peer under this lock, returned to its count when the lock ends

    std::set<SecMsgToken> setTokens;
};

class SecMsgAddress
{
public:
    SecMsgAddress() {};
    SecMsgAddress(CKeyID addr, bool receiveOn, bool receiveAnon)
    {
        address         = addr;
        fReceiveEnabled = receiveOn;
        fReceiveAnon    = receiveAnon;
    };

    CKeyID address;
    bool fReceiveEnabled;
    bool fReceiveAnon;

    size_t GetSerializeSize(int nType, int nVersion) const
    {
        return 22;
    };
    template<typename Stream>
    void Serialize(Stream &s) const
    {
        s << address;
        s << fReceiveEnabled;
        s << fReceiveAnon;
    };
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> address;
        s >> fReceiveEnabled;
        s >> fReceiveAnon;
    };
};

class SecMsgOptions
{
public:
    SecMsgOptions()
    {
        // Default options
        fNewAddressRecv     = true;
        fNewAddressAnon     = true;
        fScanIncoming       = false;
        fAddReceivedPubkeys = true;
        nMaxSendWork        = 0;
    }

    bool fNewAddressRecv;
    bool fNewAddressAnon;
    bool fScanIncoming;
    bool fAddReceivedPubkeys;
    uint32_t nMaxSendWork; // Multiple of the work at the minimum difficulty a free message may need, 0 for no limit
};

class SecMsgStored
{
public:
    int64_t              timeReceived;
    uint8_t              status;         // read etc
    uint16_t             folderId;
    CKeyID               addrTo;         // when in owned addr, when sent remote addr
    CKeyID               addrOutbox;     // owned address this copy was encrypted with
    std::vector<uint8_t> vchMessage;     // message header + encryped payload

    size_t GetSerializeSize(int nType, int nVersion) const
    {
        return sizeof(timeReceived) + sizeof(status) + sizeof(folderId) + 20 + 20 +
            GetSizeOfCompactSize(vchMessage.size()) + vchMessage.size() * sizeof(uint8_t);
    };
    template<typename Stream>
    void Serialize(Stream &s) const
    {
        s << timeReceived;
        s << status;
        s << folderId;
        s << addrTo;
        s << addrOutbox;
        s << vchMessage;
    };
    template <typename Stream>
    void Unserialize(Stream &s)
    {
        s >> timeReceived;
        s >> status;
        s >> folderId;
        s >> addrTo;
        s >> addrOutbox;
        s >> vchMessage;
    };
};

struct SendOptions {
    bool fTestFee{false};
    bool fFromFile{false};
    bool submit_msg{true};
    bool add_to_outbox{true};
    bool fund_from_rct{false};
    size_t rct_ring_size{5};
    wallet::CCoinControl *coin_control{nullptr};
    bool fund_paid_msg{true};
    int payload_format_version{0};
    int compression{-1};
    CPubKey pkTo;
    bool header_signed{false};
};

struct MessageInfo {
    CPubKey pk_from;
    int payload_version{0};
};

void AddOptions(ArgsManager& argsman);
const char *GetString(size_t errorCode);

extern std::atomic<bool> fSecMsgEnabled;
/** A key a received message is tried against, copied under cs_smsg so decryption holds no lock */
struct ScanKey
{
    CKeyID address;
    CKey key;
    bool anon{false};
    //! A locked wallet holds this address's key
    bool locked{false};
};

struct ScanKeys
{
    std::vector<ScanKey> store_keys;
    std::vector<ScanKey> wallet_keys;
    //! Wallets that were locked when the keys were copied
    std::vector<std::shared_ptr<wallet::CWallet>> locked_wallets;
};

bool SendWorkAboveLimit(const Consensus::Params &consensus, uint32_t max_send_work, const arith_uint256 &target);
//! max_difficulty: multiple of the work at the minimum difficulty senders may need, 0 for no limit
uint32_t GetNextDifficultyVote(const Consensus::Params &consensus, uint32_t last_compact, uint32_t target_compact, int auto_adjust, uint32_t max_difficulty);
//! The vote under which senders hash to target or the nearest harder one, none if no vote on the minimum difficulty's copy of the scale is that hard
std::optional<uint32_t> GetDifficultyVoteForTarget(const Consensus::Params &consensus, const arith_uint256 &target);

class CSMSG
{
public:
    void ParseArgs(const ArgsManager& args);

    int BuildBucketSet();
    int BuildPurgedSets();
    int AddWalletAddresses();
    int LoadKeyStore();

    int ReadIni();
    int WriteIni();

    bool Start(std::shared_ptr<wallet::CWallet> pwalletIn, std::vector<std::shared_ptr<wallet::CWallet>> &vpwallets, bool fScanChain);
    //! Finalise the database
    void Finalise();
    bool Shutdown();

    bool Enable(std::shared_ptr<wallet::CWallet> pwallet, std::vector<std::shared_ptr<wallet::CWallet>> &vpwallets);
    bool Disable();

    bool UnloadAllWallets();
    bool LoadWallet(std::shared_ptr<wallet::CWallet> pwallet_in);
    bool WalletUnloaded(wallet::CWallet *pwallet_removed);
    bool SetActiveWallet(std::shared_ptr<wallet::CWallet> pwallet_in);
    std::string GetWalletName();
    std::string LookupLabel(PKHash &hash);

    void GetNodesStats(int node_id, UniValue &result);
    void ListRemoteAddresses(int max_results, int offset, UniValue &result);
    void ClearBanned();
    void ShowFundingTxns(UniValue &result);

    int ReceiveData(PeerManager *peerLogic, CNode *pfrom, const std::string &strCommand, CDataStream &vRecv);
    bool SendData(CNode *pto, bool fSendTrickle);

    bool ScanBlock(const CBlock &block);
    bool ScanChainForPublicKeys(CBlockIndex *pindexStart);
    bool ScanBlockChain();
    bool ScanBuckets(bool scan_all);

    int ManageLocalKey(CKeyID &keyId, ChangeType mode);
    int WalletUnlocked(wallet::CWallet *pwallet);
    int WalletKeyChanged(CKeyID &keyId, const std::string &sLabel, ChangeType mode);

    int ScanMessage(const uint8_t *pHeader, const uint8_t *pPayload, uint32_t nPayload, bool reportToGui, bool &received_msg, bool unlocking=false);
    void GatherScanKeys(ScanKeys &scan_keys);
    int ScanWithKeys(const ScanKeys &scan_keys, const uint8_t *pHeader, const uint8_t *pPayload, uint32_t nPayload, bool reportToGui, bool &received_msg, bool unlocking=false, bool lock_rechecked=false);
    /** Record a received message for the scan thread, it is stored before it is scanned */
    int AppendPending(const uint8_t *pHeader, const uint8_t *pPayload, uint32_t nPayload);
    /** Scan the received messages recorded since the last call, and any a previous run left */
    void ProcessPending();
    uint32_t NumPendingScan() const { return m_num_pending + m_num_processing; }

    int GetStoredKey(const CKeyID &ckid, CPubKey &cpkOut);
    int GetLocalKey(const CKeyID &ckid, CPubKey &cpkOut);
    int GetLocalKey(const CKeyID &key_id, CKey &key_out);
    int GetLocalPublicKey(const std::string &strAddress, std::string &strPublicKey);

    int AddAddress(std::string &address, std::string &publicKey);
    int AddLocalAddress(const std::string &sAddress);
    int RemoveAddress(const std::string &address);
    int ImportPrivkey(const CBitcoinSecret &vchSecret, const std::string &sLabel);
    int RemovePrivkey(const std::string &address);
    int DumpPrivkey(const CKeyID &idk, CKey &key_out);

    bool SetWalletAddressOption(const CKeyID &idk, std::string sOption, bool fValue);
    bool SetSmsgAddressOption(const CKeyID &idk, std::string sOption, bool fValue);

    int ReadSmsgKey(const CKeyID &idk, CKey &key);

    int Retrieve(const SecMsgToken &token, std::vector<uint8_t> &vchData) EXCLUSIVE_LOCKS_REQUIRED(cs_smsg);
    int Remove(const SecMsgToken &token) EXCLUSIVE_LOCKS_REQUIRED(cs_smsg);

    int SmsgMisbehaving(CNode *pfrom, uint8_t n);
    //! Ask the peer for the messages in its listing this node lacks, or keep the listing while the bucket is locked or too much is asked
    int RequestListed(CNode *pfrom, int64_t time, std::vector<uint8_t> &vchData) EXCLUSIVE_LOCKS_REQUIRED(cs_smsg);
    void KeepListing(CNode *pfrom, int64_t time, const std::vector<uint8_t> &vchData);
    int Receive(PeerManager *peerLogic, CNode *pfrom, std::vector<uint8_t> &vchData);

    int CheckPurged(const SecureMessage *psmsg, const uint8_t *pPayload);

    int StoreUnscanned(const uint8_t *pHeader, const uint8_t *pPayload, uint32_t nPayload);
    int Store(const uint8_t *pHeader, const uint8_t *pPayload, uint32_t nPayload, bool fHashBucket) EXCLUSIVE_LOCKS_REQUIRED(cs_smsg);
    int Store(const SecureMessage &smsg, bool fHashBucket) EXCLUSIVE_LOCKS_REQUIRED(cs_smsg);

    int Purge(std::vector<uint8_t> &vMsgId, std::string &sError);

    int AdjustDifficulty(int64_t time);
    /** Release the buckets locked to a peer that has gone, it can no longer deliver */
    void ReleaseBucketLocks(NodeId node_id);

    int Import(SecureMessage *psmsg, std::string &sError, bool setread, bool submitmsg, bool rehashmsg=true);

    int Send(CKeyID &addressFrom, CKeyID &addressTo, std::string &message,
        SecureMessage &smsg, std::string &sError, bool fPaid, size_t nRetention,
        CAmount *nFee=nullptr, size_t *nTxBytes=nullptr,
        SendOptions opts = {});

    bool GetPowHash(const SecureMessage *psmsg, const uint8_t *pPayload, uint32_t nPayload, uint256 &hash);
    int HashMsg(const SecureMessage &smsg, const uint8_t *pPayload, uint32_t nPayload, uint160 &hash);
    int FundMsgs(std::vector<SecureMessage*> v_smsgs, std::string &sError, bool fTestFee, CAmount *nFee, size_t *nTxBytes, bool fund_from_rct, size_t nRingSize, wallet::CCoinControl *coin_control);
    /** Place message in send queue, proof of work will happen in a thread. */
    int SubmitMsg(const SecureMessage &smsg, const CKeyID &addressTo, bool stash, std::string &sError);

    std::vector<uint8_t> GetMsgID(const SecureMessage *psmsg, const uint8_t *pPayload);
    std::vector<uint8_t> GetMsgID(const SecureMessage &smsg);

    int StoreFundingTx(ChainSyncCache &cache, const CTransaction &tx, const CBlockIndex *pindex) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    int CheckFundingTx(const Consensus::Params &consensus_params, const SecureMessage *psmsg, const uint8_t *pPayload);
    int PruneFundingTxData();
    int SetBestBlock(ChainSyncCache &cache, const uint256 &block_hash, int height, int64_t time);
    int WriteCache(ChainSyncCache &cache);
    int ReadBestBlock(uint256 &block_hash, int &height);
    int ClearBestBlock();

    int Validate(const SecureMessage *psmsg, const uint8_t *pPayload, uint32_t nPayload);
    int SetHash (SecureMessage *psmsg, uint8_t *pPayload, uint32_t nPayload);

    int Encrypt(SecureMessage &smsg, const CKeyID &addressFrom, const CKeyID &addressTo, const std::string &message, SendOptions opts = {});

    int Decrypt(bool fTestOnly, const CKey &keyDest, const CKeyID &address, const uint8_t *pHeader, const uint8_t *pPayload, uint32_t nPayload, MessageData &msg, MessageInfo *msg_info=nullptr);
    int Decrypt(bool fTestOnly, const CKey &keyDest, const CKeyID &address, const SecureMessage &smsg, MessageData &msg);

    int Decrypt(bool fTestOnly, const CKeyID &address, const uint8_t *pHeader, const uint8_t *pPayload, uint32_t nPayload, MessageData &msg, MessageInfo *msg_info=nullptr);
    int Decrypt(bool fTestOnly, const CKeyID &address, const SecureMessage &smsg, MessageData &msg);

    RecursiveMutex cs_smsg; // All except inbox and outbox
    RecursiveMutex cs_smsg_enable; // Serialises Enable and Disable (Start, under Enable, may call Disable), never taken by the SMSG threads
    Mutex cs_wallet_unlocked; // Serialises WalletUnlocked, which scans its moved-aside files without cs_smsg

    SecMsgKeyStore keyStore;
    std::map<int64_t, SecMsgBucket> buckets;
    std::vector<SecMsgAddress> addresses;
    std::set<SecMsgPurged> setPurged;
    std::set<int64_t> setPurgedTimestamps;
    SecMsgOptions options;
    std::shared_ptr<wallet::CWallet> pactive_wallet; // The wallet used to fund smsges
    std::vector<std::shared_ptr<wallet::CWallet>> m_vpwallets;
    std::map<wallet::CWallet*, std::unique_ptr<interfaces::Handler>> m_wallet_unload_handlers;
    std::unique_ptr<interfaces::Handler> m_wallet_load_handler;

    int64_t start_time = 0;
    int64_t m_last_changed = 0;  // Updated whenever a message is stored
    int64_t nLastProcessedPurged = 0;
    CAmount m_absurd_smsg_fee = 500 * COIN;

    uint16_t m_smsg_max_receive_count{SMSG_DEFAULT_MAXRCV};
    int64_t m_bantime{SMSG_DEFAULT_BANTIME};
    bool m_addnewkeys{false};
    std::string m_notify_cmd;
    fs::path m_smsg_storedir;

    std::map<int64_t, int64_t> m_show_requests;

    CThreadInterrupt m_thread_interrupt;
    std::thread thread_smsg;
    std::thread thread_smsg_pow;
    std::thread thread_smsg_scan;

    bool m_scan_paused{false};
    Mutex m_pending_mutex;
    std::atomic<uint32_t> m_num_pending{0};
    std::atomic<uint32_t> m_num_processing{0};

    bool m_track_funding_txns{false};
    SecMsgDB m_chain_sync_db;

    node::NodeContext *m_node = nullptr;
};

//! The work senders hashing to compact do, as a multiple of the work at the minimum difficulty
double GetDifficulty(const Consensus::Params &consensus, uint32_t compact);

} // namespace smsg

extern smsg::CSMSG smsgModule;

#endif // PARTICL_SMSG_SMESSAGE_H
