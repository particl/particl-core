#!/usr/bin/env python3
# Copyright (c) 2026 The Particl Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test the SMSG sync flow against a peer that sends what it was not asked for."""

import struct
import time

from collections import defaultdict
from io import BytesIO

from test_framework.test_particl import ParticlTestFramework
from test_framework.messages import deser_string, ser_string
from test_framework.p2p import MESSAGEMAP, P2PInterface, p2p_lock
from test_framework.util import assert_equal

BUCKET_LEN = 120  # Regtest, -smsgsregtestadjust
SMSG_HDR_LEN = 108
SMSG_VERSION = 1


class msg_smsg:
    __slots__ = ("data",)
    msgtype = b""

    def __init__(self, data=b""):
        self.data = data

    def deserialize(self, f):
        self.data = f.read()

    def serialize(self):
        return self.data

    def __repr__(self):
        return "%s(%d bytes)" % (self.msgtype.decode(), len(self.data))


SMSG_MESSAGES = {}
for name in ("smsgPing", "smsgPong", "smsgDisabled", "smsgInv", "smsgShow", "smsgHave", "smsgWant", "smsgMsg", "smsgIgnore"):
    SMSG_MESSAGES[name] = type("msg_" + name, (msg_smsg,), {"__slots__": (), "msgtype": name.encode()})
    MESSAGEMAP[name.encode()] = SMSG_MESSAGES[name]


def msg_time(raw):
    return struct.unpack("<q", raw[11:19])[0]


def msg_token(raw):
    return raw[11:19] + raw[SMSG_HDR_LEN:SMSG_HDR_LEN + 8]


def inv_data(bucket_time, num_messages):
    return struct.pack("<I", 1) + struct.pack("<qII", bucket_time, num_messages, 0)


def have_data(bucket_time, raws):
    return struct.pack("<q", bucket_time) + b"".join(msg_token(raw) for raw in raws)


def batch_data(bucket_time, raws):
    return struct.pack("<Iq", len(raws), bucket_time) + b"".join(raws)


def shown_buckets(data):
    count = struct.unpack("<I", data[:4])[0]
    return [struct.unpack("<q", data[4 + 8 * i:12 + 8 * i])[0] for i in range(count)]


def wanted_tokens(data):
    return set(data[8 + 16 * i:24 + 16 * i] for i in range((len(data) - 8) // 16))


class SmsgPeer(P2PInterface):
    def __init__(self):
        super().__init__()
        self.smsg_received = defaultdict(list)

    def send_smsg(self, name, data):
        self.send_message(SMSG_MESSAGES[name](ser_string(data)))

    def store(self, message):
        self.smsg_received[message.msgtype.decode()].append(deser_string(BytesIO(message.data)))

    def on_smsgPing(self, message):
        self.send_message(SMSG_MESSAGES["smsgPong"](struct.pack("<i", SMSG_VERSION)))

    def on_smsgPong(self, message):
        pass

    def on_smsgDisabled(self, message):
        pass

    def on_smsgInv(self, message):
        self.store(message)

    def on_smsgShow(self, message):
        self.store(message)

    def on_smsgHave(self, message):
        self.store(message)

    def on_smsgWant(self, message):
        self.store(message)

    def on_smsgMsg(self, message):
        self.store(message)

    def on_smsgIgnore(self, message):
        self.store(message)

    def clear(self):
        with p2p_lock:
            self.smsg_received.clear()

    def received(self, name):
        with p2p_lock:
            return list(self.smsg_received[name])


class SmsgSyncTest(ParticlTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [['-debug=1', '-smsgscanincoming', '-smsgsaddnewkeys'] for i in range(self.num_nodes)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.add_nodes(self.num_nodes, extra_args=self.extra_args)
        self.start_nodes()
        self.connect_nodes(0, 1)

    def make_messages(self, node, address, count):
        """Messages node sends to itself, all in one bucket, as relayed on the network"""
        by_bucket = defaultdict(list)
        for i in range(count * 3):
            ro = node.smsgsend(address, address, 'Message %d' % i)
            assert_equal(ro['result'], 'Sent.')
            msgid = ro['msgid']
            self.wait_until(lambda: node.smsg(msgid)['location'] == 'inbox')
            raw = bytes.fromhex(node.smsg(msgid, {'export': True})['raw'])
            bucket_time = msg_time(raw) - msg_time(raw) % BUCKET_LEN
            by_bucket[bucket_time].append(raw)
            if len(by_bucket[bucket_time]) == count:
                return bucket_time, by_bucket[bucket_time]
        raise AssertionError('Could not make %d messages in one bucket' % count)

    def peer_state(self, node):
        peers = node.smsgpeers()
        assert_equal(len(peers), 1)
        return peers[0]

    def num_stored(self, node):
        return node.smsgbuckets()['total']['messages']

    def num_active(self, node, bucket_time):
        for bucket in node.smsgbuckets()['buckets']:
            if bucket['bucket'] == str(bucket_time):
                return int(bucket['active messages'])
        return 0

    def request(self, node, peer, bucket_time, listed, expect_wanted, claimed=None):
        """Announce the bucket, answer the node's smsgShow with a listing, wait for its smsgWant"""
        peer.clear()
        peer.send_smsg("smsgInv", inv_data(bucket_time, len(listed) if claimed is None else claimed))
        peer.wait_until(lambda: any(bucket_time in shown_buckets(d) for d in peer.smsg_received["smsgShow"]))
        peer.send_smsg("smsgHave", have_data(bucket_time, listed))
        expected = set(msg_token(raw) for raw in expect_wanted)
        peer.wait_until(lambda: any(d[:8] == struct.pack("<q", bucket_time) and wanted_tokens(d) == expected
                                    for d in peer.smsg_received["smsgWant"]))
        assert_equal(self.peer_state(node)['numwantsent'], len(expect_wanted))

    def run_test(self):
        nodes = self.nodes
        run_start = int(time.time())

        self.import_genesis_coins_a(nodes[1])
        address1 = nodes[1].getnewaddress()
        self.wait_until(lambda: not nodes[0].getblockchaininfo()['initialblockdownload'])
        self.wait_until(lambda: not nodes[1].getblockchaininfo()['initialblockdownload'])

        self.log.info('Making messages node0 has never seen')
        self.disconnect_nodes(0, 1)
        bucket_time, (msg_a, msg_b, msg_c, msg_d) = self.make_messages(nodes[1], address1, 4)
        assert_equal(self.num_stored(nodes[0]), 0)

        peer = nodes[0].add_p2p_connection(SmsgPeer())
        self.wait_until(lambda: len(nodes[0].smsgpeers()) == 1 and nodes[0].smsgpeers()[0]['version'] == SMSG_VERSION)

        self.log.info('An unsolicited batch is not stored')
        misbehaving = self.peer_state(nodes[0])['misbehaving']
        peer.send_smsg("smsgMsg", batch_data(bucket_time, [msg_a]))
        peer.sync_with_ping()
        assert_equal(self.num_stored(nodes[0]), 0)
        assert (self.peer_state(nodes[0])['misbehaving'] > misbehaving)

        self.log.info('An unsolicited listing gets no request')
        misbehaving = self.peer_state(nodes[0])['misbehaving']
        peer.clear()
        peer.send_smsg("smsgHave", have_data(bucket_time, [msg_a]))
        peer.sync_with_ping()
        time.sleep(3)
        assert_equal(peer.received("smsgWant"), [])
        assert (self.peer_state(nodes[0])['misbehaving'] > misbehaving)

        self.log.info('A solicited batch is stored and the request count is given back')
        self.request(nodes[0], peer, bucket_time, [msg_a], [msg_a])
        peer.send_smsg("smsgMsg", batch_data(bucket_time, [msg_a]))
        self.wait_until(lambda: self.num_stored(nodes[0]) == 1)
        assert_equal(self.peer_state(nodes[0])['numwantsent'], 0)

        self.log.info('A refused message does not stop the rest of the batch')
        self.request(nodes[0], peer, bucket_time, [msg_a, msg_b, msg_c], [msg_b, msg_c])
        msg_b_bad = msg_b[:-1] + bytes((msg_b[-1] ^ 1,))
        peer.send_smsg("smsgMsg", batch_data(bucket_time, [msg_b_bad, msg_c]))
        self.wait_until(lambda: self.num_stored(nodes[0]) == 2)
        peer.sync_with_ping()
        assert_equal(self.num_stored(nodes[0]), 2)
        assert_equal(self.peer_state(nodes[0])['numwantsent'], 0)

        self.log.info('A message the node already has does not drop the rest of the batch')
        self.request(nodes[0], peer, bucket_time, [msg_a, msg_b, msg_c, msg_d], [msg_b, msg_d])
        nodes[0].smsgimport(msg_b.hex(), {'submitmsg': True})
        assert_equal(self.num_stored(nodes[0]), 3)
        peer.send_smsg("smsgMsg", batch_data(bucket_time, [msg_b, msg_d]))
        self.wait_until(lambda: self.num_stored(nodes[0]) == 4)
        assert_equal(self.peer_state(nodes[0])['numwantsent'], 0)

        self.log.info('Answers to the node\'s own requests are not counted against the peer\'s rate limit')
        bucket_time, answers = self.make_messages(nodes[1], address1, 3)
        self.restart_node(0, extra_args=self.extra_args[0] + ['-smsgmaxreceive=8'])
        peer = nodes[0].add_p2p_connection(SmsgPeer())
        self.wait_until(lambda: len(nodes[0].smsgpeers()) == 1 and nodes[0].smsgpeers()[0]['version'] == SMSG_VERSION)
        # One batch answers a request, as particld answers a smsgWant: three rounds make nine messages, three of them counted
        with nodes[0].assert_debug_log(expected_msgs=[], unexpected_msgs=['exceeded rate limit']):
            for i, raw in enumerate(answers):
                self.request(nodes[0], peer, bucket_time, [raw], [raw], claimed=self.num_active(nodes[0], bucket_time) + 1)
                peer.send_smsg("smsgMsg", batch_data(bucket_time, [raw]))
                self.wait_until(lambda: self.num_stored(nodes[0]) == 5 + i)
        assert_equal(self.peer_state(nodes[0])['ignoreuntil'], 0)

        self.log.info('A lock that times out while the peer is ignored costs no points')
        bucket_time, (msg_held, msg_e) = self.make_messages(nodes[1], address1, 2)
        self.restart_node(0, extra_args=self.extra_args[0])
        # An empty bucket is removed before its lock can time out
        nodes[0].smsgimport(msg_held.hex(), {'submitmsg': True})
        peer = nodes[0].add_p2p_connection(SmsgPeer())
        self.wait_until(lambda: len(nodes[0].smsgpeers()) == 1 and nodes[0].smsgpeers()[0]['version'] == SMSG_VERSION)
        # The node only asks for a listing of a bucket the peer claims more active messages in
        self.request(nodes[0], peer, bucket_time, [msg_e], [msg_e], claimed=self.num_active(nodes[0], bucket_time) + 1)
        for i in range(5):
            peer.send_smsg("smsgMsg", batch_data(bucket_time - BUCKET_LEN, [msg_e]))
        self.wait_until(lambda: self.peer_state(nodes[0])['ignoreuntil'] > 0)
        assert_equal(self.peer_state(nodes[0])['misbehaving'], 0)
        peer.clear()
        with nodes[0].assert_debug_log(expected_msgs=['Lock on bucket %d for peer' % bucket_time, 'is ignored, no penalty for the lock'],
                                       unexpected_msgs=['This node will ignore peer'], timeout=150):
            pass
        peer.sync_with_ping()
        assert_equal(self.peer_state(nodes[0])['misbehaving'], 0)
        assert_equal(peer.received("smsgIgnore"), [])

        self.log.info('A listing that comes while another peer holds the bucket lock is asked for when the lock ends')
        bucket_time, (msg_f, msg_g) = self.make_messages(nodes[1], address1, 2)
        self.restart_node(0, extra_args=self.extra_args[0])
        peer_a = nodes[0].add_p2p_connection(SmsgPeer())
        peer_b = nodes[0].add_p2p_connection(SmsgPeer())
        self.wait_until(lambda: len(nodes[0].smsgpeers()) == 2 and all(p['version'] == SMSG_VERSION for p in nodes[0].smsgpeers()))
        stored = self.num_stored(nodes[0])
        # Earlier steps can leave messages in this bucket, and the node only asks a peer that claims more
        held = self.num_active(nodes[0], bucket_time)
        peer_a.send_smsg("smsgInv", inv_data(bucket_time, held + 1))
        peer_a.wait_until(lambda: any(bucket_time in shown_buckets(d) for d in peer_a.smsg_received["smsgShow"]))
        peer_b.send_smsg("smsgInv", inv_data(bucket_time, held + 2))
        peer_b.wait_until(lambda: any(bucket_time in shown_buckets(d) for d in peer_b.smsg_received["smsgShow"]))
        peer_a.send_smsg("smsgHave", have_data(bucket_time, [msg_f]))
        peer_a.wait_until(lambda: any(wanted_tokens(d) == {msg_token(msg_f)} for d in peer_a.smsg_received["smsgWant"]))
        with nodes[0].assert_debug_log(expected_msgs=['Bucket %d lock count' % bucket_time]):
            peer_b.send_smsg("smsgHave", have_data(bucket_time, [msg_f, msg_g]))
            peer_b.sync_with_ping()
        peer_a.send_smsg("smsgMsg", batch_data(bucket_time, [msg_f]))
        peer_b.wait_until(lambda: any(wanted_tokens(d) == {msg_token(msg_g)} for d in peer_b.smsg_received["smsgWant"]))
        peer_b.send_smsg("smsgMsg", batch_data(bucket_time, [msg_g]))
        self.wait_until(lambda: self.num_stored(nodes[0]) == stored + 2)

        self.log.info('An answer that comes after the tick removed its empty bucket is stored')
        # Two hours before the run's first message, a bucket node0 holds nothing of
        nodes[1].setmocktime(run_start - 2 * BUCKET_LEN)
        bucket_time, (msg_late,) = self.make_messages(nodes[1], address1, 1)
        nodes[1].setmocktime(0)
        self.restart_node(0, extra_args=self.extra_args[0])
        assert_equal(self.num_active(nodes[0], bucket_time), 0)
        peer = nodes[0].add_p2p_connection(SmsgPeer())
        self.wait_until(lambda: len(nodes[0].smsgpeers()) == 1 and nodes[0].smsgpeers()[0]['version'] == SMSG_VERSION)
        with nodes[0].assert_debug_log(expected_msgs=['Removing bucket %d.' % bucket_time], timeout=60):
            self.request(nodes[0], peer, bucket_time, [msg_late], [msg_late])
        misbehaving = self.peer_state(nodes[0])['misbehaving']
        with nodes[0].assert_debug_log(expected_msgs=[], unexpected_msgs=['unsolicited']):
            peer.send_smsg("smsgMsg", batch_data(bucket_time, [msg_late]))
            self.wait_until(lambda: self.num_active(nodes[0], bucket_time) == 1)
        assert_equal(self.peer_state(nodes[0])['misbehaving'], misbehaving)

        self.log.info('The first smsgWant for a bucket the node listed to the peer is not counted against its rate limit')
        self.restart_node(0, extra_args=self.extra_args[0] + ['-smsgmaxreceive=8'])
        peer = nodes[0].add_p2p_connection(SmsgPeer())
        self.wait_until(lambda: len(nodes[0].smsgpeers()) == 1 and nodes[0].smsgpeers()[0]['version'] == SMSG_VERSION)
        peer.send_smsg("smsgShow", struct.pack("<Iq", 1, bucket_time))
        peer.wait_until(lambda: any(d[:8] == struct.pack("<q", bucket_time) for d in peer.smsg_received["smsgHave"]))
        counted = self.peer_state(nodes[0])['receivecounter']
        peer.send_smsg("smsgWant", have_data(bucket_time, [msg_late]))
        peer.wait_until(lambda: len(peer.smsg_received["smsgMsg"]) == 1)
        # The counter only decays meanwhile
        assert self.peer_state(nodes[0])['receivecounter'] <= counted

        self.log.info('A repeated smsgWant is counted, and the rate limit tells the peer it is ignored')
        with nodes[0].assert_debug_log(expected_msgs=['exceeded rate limit']):
            for _ in range(20):
                if peer.received("smsgIgnore"):
                    break
                peer.send_smsg("smsgWant", have_data(bucket_time, [msg_late]))
                peer.sync_with_ping()
        ignored = peer.received("smsgIgnore")
        assert_equal(len(ignored), 1)
        assert struct.unpack("<q", ignored[0][:8])[0] > int(time.time())


if __name__ == '__main__':
    SmsgSyncTest().main()
