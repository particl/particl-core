#!/usr/bin/env python3
# Copyright (c) 2026 The Particl Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Time how long the node takes to remove expired loose headers.

Each removed header costs one walk of the block index, so the cost per entry walked is reported.
Run with: test_runner.py --particltiming --withstdout
"""

import time

from datetime import datetime

from test_framework.test_particl import ParticlTestFramework
from test_framework.messages import CBlockHeader, msg_headers
from test_framework.p2p import P2PInterface

HEADERS_PER_CHAIN = 10
MAX_LOOSE_HEADER_TIME = 120
REMOVAL_LINE = 'loose headers from'


class LooseHeaderTimingTest(ParticlTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-debug=1', '-logtimemicros', '-nosmsg', '-banscore=2000000', '-reservebalance=1000000']]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.add_nodes(self.num_nodes, extra_args=self.extra_args)
        self.start_nodes()

    def create_block_header(self, node, hashPrevBlock, hashMerkleRoot, target_block_hash):
        target_block = node.getblock(target_block_hash, 2)
        block = CBlockHeader(is_part=True)
        block.nTime = target_block['time']
        block.hashPrevBlock = hashPrevBlock
        block.nVersion = target_block['version']
        block.nBits = int(target_block['bits'], 16)
        block.hashMerkleRoot = hashMerkleRoot
        block.hashWitnessMerkleRoot = 0
        block.calc_sha256()
        return block

    def removal_times(self, node, from_offset):
        times = []
        with open(node.debug_log_path, 'r', encoding='utf8') as fp:
            fp.seek(from_offset)
            for line in fp:
                if REMOVAL_LINE in line:
                    times.append(datetime.strptime(line.split(' ', 1)[0], '%Y-%m-%dT%H:%M:%S.%fZ'))
        return times

    def run_test(self):
        node = self.nodes[0]
        peer = node.add_p2p_connection(P2PInterface())

        node.extkeyimportmaster('pact mammal barrel matrix local final lecture chunk wasp survey bid various book strong spread fall ozone daring like topple door fatigue limb olympic', '', 'true')
        node.getnewextaddress('lblExtTest')
        node.rescanblockchain()
        node.walletsettings('stakelimit', {'height': 20})
        node.reservebalance(False)
        assert (self.wait_for_height(node, 20, 2000))
        node.reservebalance(True, 10000000)

        base_size = node.getblockchaininfo()['blockindexsize']
        block_count = node.getblockcount()
        past_block_hash = node.getblockhash(block_count - HEADERS_PER_CHAIN - 1)
        target_hashes = [node.getblockhash(block_count - HEADERS_PER_CHAIN + b) for b in range(HEADERS_PER_CHAIN)]

        self.log.info('Sending loose headers up to the node\'s limit')
        last_size = base_size
        chain = 0
        while True:
            prev_hash = int(past_block_hash, 16)
            headers = []
            for b in range(HEADERS_PER_CHAIN):
                header = self.create_block_header(node, prev_hash, chain + 1, target_hashes[b])
                prev_hash = int(header.hash, 16)
                headers.append(header)
            msg = msg_headers()
            msg.headers.extend(headers)
            peer.send_message(msg)
            peer.sync_with_ping()
            chain += 1
            size = node.getblockchaininfo()['blockindexsize']
            if size == last_size:
                break
            last_size = size
        loose_size = node.getblockchaininfo()['blockindexsize']
        num_headers = loose_size - base_size
        assert num_headers > 0
        self.log.info('Block index: %d entries, %d of them loose headers' % (loose_size, num_headers))

        with open(node.debug_log_path, 'r', encoding='utf8') as fp:
            fp.seek(0, 2)
            log_offset = fp.tell()
        node.setmocktime(int(time.time()) + MAX_LOOSE_HEADER_TIME + 60)
        self.wait_until(lambda: node.getblockchaininfo()['blockindexsize'] == base_size, timeout=600)
        node.setmocktime(0)

        times = self.removal_times(node, log_offset)
        assert len(times) > 0
        duration_s = (times[-1] - times[0]).total_seconds()
        entries_walked = num_headers * (loose_size + base_size) / 2
        self.log.info('Removal of %d loose headers: %d removal calls, %.3f ms from the first to the last' % (
            num_headers, len(times), duration_s * 1000))
        self.log.info('  %.1f us per header, %.2f ns per block index entry walked (%d entries walked on average per header)' % (
            duration_s * 1e6 / num_headers, duration_s * 1e9 / entries_walked, (loose_size + base_size) / 2))


if __name__ == '__main__':
    LooseHeaderTimingTest().main()
