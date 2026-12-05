#!/usr/bin/env python3
# Copyright (c) 2026 The Particl Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test that a block failing validation can't change or add to the block index."""

from test_framework.test_particl import ParticlTestFramework
from test_framework.messages import (
    CBlock,
    CInv,
    MSG_BLOCK,
    from_hex,
    msg_block,
    msg_inv,
)
from test_framework.p2p import P2PInterface
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)


class NoFetchPeer(P2PInterface):
    # A block sent for a plain getdata has no witness data, which this framework's decoder can't read
    def on_inv(self, message):
        pass


class BadBlockTest(ParticlTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [['-debug=1', '-nosmsg', '-banscore=2000000', '-reservebalance=1000000'] for i in range(self.num_nodes)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.add_nodes(self.num_nodes, extra_args=self.extra_args)
        self.start_nodes()
        self.connect_nodes(0, 1)
        self.sync_all()

    def stake_one(self):
        nodes = self.nodes
        height = nodes[0].getblockcount() + 1
        nodes[0].walletsettings('stakelimit', {'height': height})
        nodes[0].reservebalance(False)
        assert (self.wait_for_height(nodes[0], height, 120))
        nodes[0].reservebalance(True, 10000000)
        self.sync_all()
        assert_equal(nodes[1].getblockcount(), height)

    def run_test(self):
        nodes = self.nodes

        nodes[0].extkeyimportmaster('pact mammal barrel matrix local final lecture chunk wasp survey bid various book strong spread fall ozone daring like topple door fatigue limb olympic', '', 'true')
        nodes[0].getnewextaddress('lblExtTest')
        nodes[0].rescanblockchain()

        self.stakeBlocks(5)

        peer = nodes[0].add_p2p_connection(NoFetchPeer())

        self.log.info('A copy of the tip with a bad signature has the tip\'s hash')
        tip_hash = nodes[0].getbestblockhash()
        b = from_hex(CBlock(), nodes[0].getblock(tip_hash, 0))
        b.blocksig = b.blocksig[:-1] + bytes((b.blocksig[-1] ^ 1,))
        b.rehash()
        assert_equal(b.hash, tip_hash)
        peer.send_message(msg_block(block=b))
        peer.sync_with_ping()

        self.log.info('The tip must still be built on')
        assert_equal(nodes[0].getbestblockhash(), tip_hash)
        self.stake_one()
        assert_equal(nodes[0].getblock(nodes[0].getbestblockhash())['previousblockhash'], tip_hash)

        self.log.info('A failing block with an unknown parent must not be added to the block index')
        index_size = nodes[0].getblockchaininfo()['blockindexsize']
        b = from_hex(CBlock(), nodes[0].getblock(nodes[0].getbestblockhash(), 0))
        b.hashPrevBlock = 0x1234567812345678123456781234567812345678123456781234567812345678
        b.nBits = 0x01010000
        b.rehash()
        peer.send_message(msg_block(block=b))
        peer.sync_with_ping()

        self.log.info('Announcing that block must not make the node look for a common ancestor with it')
        announcer = nodes[0].add_p2p_connection(NoFetchPeer())
        announcer.send_message(msg_inv([CInv(MSG_BLOCK, b.sha256)]))
        announcer.sync_with_ping()
        announcer.sync_with_ping()
        assert_equal(nodes[0].getblockchaininfo()['blockindexsize'], index_size)
        assert_raises_rpc_error(-5, 'Block not found', nodes[0].getblockheader, b.hash)

        self.log.info('The node carries on')
        self.stake_one()

        self.log.info('A copy of a buried block with a bad signature changes nothing, also after a restart')
        buried_hash = nodes[0].getblockhash(2)
        b = from_hex(CBlock(), nodes[0].getblock(buried_hash, 0))
        b.blocksig = bytes(len(b.blocksig))
        b.rehash()
        assert_equal(b.hash, buried_hash)
        peer.send_message(msg_block(block=b))
        peer.sync_with_ping()
        height = nodes[0].getblockcount()
        best_hash = nodes[0].getbestblockhash()

        self.stop_node(0)
        self.start_node(0, self.extra_args[0] + ['-wallet=default_wallet',])
        self.connect_nodes(0, 1)
        assert_equal(nodes[0].getblockcount(), height)
        assert_equal(nodes[0].getbestblockhash(), best_hash)
        for tip in nodes[0].getchaintips():
            assert (tip['status'] != 'invalid')
        self.stake_one()


if __name__ == '__main__':
    BadBlockTest().main()
