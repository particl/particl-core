// Copyright (c) 2018-2019 The Particl Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef PARTICL_SMSG_NET_H
#define PARTICL_SMSG_NET_H

#include <sync.h>
#include <threadsafety.h>

#include <set>

const uint32_t SMSG_RCVCOUNT_REDUCE = 200;

namespace SMSGMsgType {
extern const char *PING;
extern const char *PONG;
extern const char *DISABLED;
extern const char *INV;
extern const char *SHOW;
extern const char *HAVE;
extern const char *WANT;
extern const char *MSG;
extern const char *IGNORING;
};

class PeerBucket
{
public:
    PeerBucket(uint32_t active, uint32_t hash) : m_active(active), m_hash(hash) {};
    uint32_t m_active;
    uint32_t m_hash;
};

class SecMsgNode
{
public:
    RecursiveMutex cs_smsg_net;
    int64_t lastSeen = 0;
    int64_t lastMatched = 0;
    int64_t ignoreUntil = 0;
    uint16_t misbehaving = 0;
    int64_t m_misbehaving_time = 0;
    uint16_t m_num_want_sent = 0;
    uint16_t m_receive_counter = 0;
    uint16_t m_ignored_counter = 0;
    bool fEnabled = false;
    int m_version = 0;
    std::map<int64_t, PeerBucket> m_buckets GUARDED_BY(cs_smsg_net);
    std::map<int64_t, int64_t> m_buckets_last_shown;
    //! Buckets this node listed to the peer and the peer has not sent a smsgWant for since: that one smsgWant answers the listing
    std::set<int64_t> m_listed_unwanted GUARDED_BY(cs_smsg_net);
    //! Buckets this node sent the peer a smsgShow for, by bucket time: a smsgHave is only taken for one of these
    std::map<int64_t, int64_t> m_show_requested GUARDED_BY(cs_smsg_net);
    //! Buckets this node sent the peer a smsgWant for, and how many asked messages it has not delivered yet: a smsgMsg is only taken for these
    std::map<int64_t, uint32_t> m_want_requested GUARDED_BY(cs_smsg_net);
    //! Listings of this peer that came while their bucket was locked or too many messages were asked, by bucket time: SendData asks for them once that ends
    std::map<int64_t, std::vector<uint8_t>> m_kept_listings GUARDED_BY(cs_smsg_net);
    size_t m_kept_tokens GUARDED_BY(cs_smsg_net) = 0;

    //! A lock this peer held on the bucket has ended: its asked messages are no longer in flight
    void ReturnWanted(int64_t bucket_time, uint32_t n, bool keep_allowance = false) {
        LOCK(cs_smsg_net);
        m_num_want_sent = n < m_num_want_sent ? m_num_want_sent - n : 0;
        if (!keep_allowance) {
            m_want_requested.erase(bucket_time);
        }
    }

    //! 100 points wear off over one bantime
    void DecayMisbehaving(int64_t now, int64_t bantime) {
        LOCK(cs_smsg_net);
        if (misbehaving == 0 || bantime <= 0) {
            m_misbehaving_time = now;
            return;
        }
        const int64_t points = (now - m_misbehaving_time) * 100 / bantime;
        if (points < 1) {
            return;
        }
        if (points >= misbehaving) {
            misbehaving = 0;
            m_misbehaving_time = now;
        } else {
            misbehaving = static_cast<uint16_t>(misbehaving - points);
            m_misbehaving_time += (points * bantime + 99) / 100;
        }
    }

    void DecSmsgMisbehaving() {
        LOCK(cs_smsg_net);
        if (m_receive_counter < SMSG_RCVCOUNT_REDUCE) {
            m_receive_counter = 0;
        } else {
            m_receive_counter -= SMSG_RCVCOUNT_REDUCE;
        }
    }
};

#endif // PARTICL_SMSG_NET_H
