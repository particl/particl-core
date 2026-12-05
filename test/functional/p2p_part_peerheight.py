#!/usr/bin/env python3
# Copyright (c) 2026 The Particl Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test that the chain heights peers claim can't stop a synced node staking."""

from test_framework.test_particl import ParticlTestFramework
from test_framework.messages import msg_ping
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal


class NoFetchPeer(P2PInterface):
    # A block sent for a plain getdata has no witness data, which this framework's decoder can't read
    def on_inv(self, message):
        pass


class PeerHeightTest(ParticlTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [['-debug=1', '-nosmsg', '-checkpeerheight=1', '-reservebalance=1000000'] for i in range(self.num_nodes)]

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

    def claim_height(self, peers, height):
        for n, peer in enumerate(peers):
            nonce = height + n
            peer.send_message(msg_ping(nonce=nonce, height=height))
            peer.wait_until(lambda: 'pong' in peer.last_message and peer.last_message['pong'].nonce == nonce)

    def run_test(self):
        nodes = self.nodes

        nodes[0].extkeyimportmaster('pact mammal barrel matrix local final lecture chunk wasp survey bid various book strong spread fall ozone daring like topple door fatigue limb olympic', '', 'true')
        nodes[0].getnewextaddress('lblExtTest')
        nodes[0].rescanblockchain()

        self.stakeBlocks(3)

        peers = [nodes[0].add_p2p_connection(NoFetchPeer()) for i in range(5)]

        self.log.info('Most peers claim a far longer chain and deliver nothing')
        self.claim_height(peers, 1000000)
        self.stake_one()


if __name__ == '__main__':
    PeerHeightTest().main()
