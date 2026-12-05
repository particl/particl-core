#!/usr/bin/env python3
# Copyright (c) 2026 The Particl Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Time a peer's ping sent right behind an SMSG message for the node, one for another node, and none.

Prints timings to compare builds: test_runner.py --particltiming --withstdout, again with BITCOIND set to another particld.
"""

import random
import statistics
import time

from collections import defaultdict

from test_framework.test_particl import ParticlTestFramework
from test_framework.messages import msg_ping
from test_framework.util import assert_equal

_smsg = __import__('p2p_part_smsg')

DAYS_RETENTION = 7


class TimingPeer(_smsg.SmsgPeer):
    def __init__(self):
        super().__init__()
        self.pong_at = {}

    def on_pong(self, message):
        self.pong_at[message.nonce] = time.perf_counter()


class SmsgTimingTest(ParticlTestFramework):
    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument('--keys', dest='keys', type=int, default=1, help='SMSG keys on the probed node (default: 1)')
        parser.add_argument('--trials', dest='trials', type=int, default=30, help='Probes of each kind (default: 30)')

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [['-smsgscanincoming', '-smsgsaddnewkeys'] for i in range(self.num_nodes)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.add_nodes(self.num_nodes, extra_args=self.extra_args)
        self.start_nodes()
        self.connect_nodes(0, 1)

    def make_raw(self, node, address, text):
        ro = node.smsgsend(address, address, text, False, DAYS_RETENTION)
        assert_equal(ro['result'], 'Sent.')
        msgid = ro['msgid']
        self.wait_until(lambda: node.smsg(msgid)['location'] == 'inbox')
        return bytes.fromhex(node.smsg(msgid, {'export': True})['raw'])

    def request(self, peer, raw, counts):
        """Take the node through the sync flow until it asks for raw, return the batch that answers it"""
        bucket_time = _smsg.msg_time(raw) - _smsg.msg_time(raw) % _smsg.BUCKET_LEN
        peer.clear()
        peer.send_smsg("smsgInv", _smsg.inv_data(bucket_time, counts[bucket_time] + 1))
        peer.wait_until(lambda: any(bucket_time in _smsg.shown_buckets(d) for d in peer.smsg_received["smsgShow"]))
        peer.send_smsg("smsgHave", _smsg.have_data(bucket_time, [raw]))
        token = _smsg.msg_token(raw)
        peer.wait_until(lambda: any(token in _smsg.wanted_tokens(d) for d in peer.smsg_received["smsgWant"]))
        counts[bucket_time] += 1
        return _smsg.batch_data(bucket_time, [raw])

    def ping_ms(self, peer, batch):
        nonce = random.getrandbits(63)
        start = time.perf_counter()
        if batch is not None:
            peer.send_smsg("smsgMsg", batch)
        peer.send_message(msg_ping(nonce=nonce))
        peer.wait_until(lambda: nonce in peer.pong_at)
        return (peer.pong_at[nonce] - start) * 1000

    def run_test(self):
        nodes = self.nodes
        trials = self.options.trials

        self.import_genesis_coins_a(nodes[1])
        address_for_node0 = nodes[1].getnewaddress()
        address_for_other = nodes[1].getnewaddress()
        nodes[0].extkeyimportmaster(nodes[0].mnemonic('new')['master'])
        nodes[0].smsgimportprivkey(nodes[1].dumpprivkey(address_for_node0), 'probed')
        for i in range(self.options.keys - 1):
            nodes[0].getnewaddress()
        ro = nodes[0].smsglocalkeys('all')
        num_keys = len(ro.get('smsg_keys', [])) + len(ro.get('wallet_keys', []))
        self.wait_until(lambda: not nodes[0].getblockchaininfo()['initialblockdownload'])
        self.wait_until(lambda: not nodes[1].getblockchaininfo()['initialblockdownload'])

        self.disconnect_nodes(0, 1)
        self.log.info('Making %d messages for node0 and %d for another node' % (trials, trials))
        for_node0 = [self.make_raw(nodes[1], address_for_node0, 'For node0 %d' % i) for i in range(trials)]
        for_other = [self.make_raw(nodes[1], address_for_other, 'For another node %d' % i) for i in range(trials)]

        peer = nodes[0].add_p2p_connection(TimingPeer())
        self.wait_until(lambda: len(nodes[0].smsgpeers()) == 1 and nodes[0].smsgpeers()[0]['version'] == _smsg.SMSG_VERSION)

        probes = [('for node', raw) for raw in for_node0] + [('not for node', raw) for raw in for_other] + [('no message', None)] * trials
        random.shuffle(probes)
        counts = defaultdict(int)
        results = defaultdict(list)
        self.log.info('Timing %d probes against %d keys' % (len(probes), num_keys))
        for kind, raw in probes:
            batch = self.request(peer, raw, counts) if raw is not None else None
            peer.sync_with_ping()
            results[kind].append(self.ping_ms(peer, batch))

        self.wait_until(lambda: nodes[0].smsggetinfo().get('pending_scan', 0) == 0)
        assert_equal(nodes[0].smsgbuckets()['total']['messages'], 2 * trials)
        assert_equal(len(nodes[0].smsginbox('all')['messages']), trials)

        self.log.info('Ping round trip in ms, %d keys on the node, %d probes of each kind:' % (num_keys, trials))
        for kind in ('no message', 'not for node', 'for node'):
            values = results[kind]
            self.log.info('  %-12s median %.3f  mean %.3f  min %.3f  max %.3f' % (
                kind, statistics.median(values), statistics.mean(values), min(values), max(values)))

        hit, miss = results['for node'], results['not for node']
        threshold = (statistics.median(hit) + statistics.median(miss)) / 2
        hit_is_slower = statistics.median(hit) > statistics.median(miss)
        hits_told = sum(1 for v in hit if (v > threshold) == hit_is_slower)
        misses_told = sum(1 for v in miss if (v > threshold) != hit_is_slower)
        self.log.info('  Split at %.3f ms: %d of %d messages for the node and %d of %d not for it fall on their own side' % (
            threshold, hits_told, trials, misses_told, trials))


if __name__ == '__main__':
    SmsgTimingTest().main()
