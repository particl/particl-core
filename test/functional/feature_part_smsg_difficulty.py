#!/usr/bin/env python3
# Copyright (c) 2026 The Particl Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test free messages are accepted at an SMSG difficulty where adding the verify tolerance carries into the exponent."""

from test_framework.test_particl import ParticlTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

SMSG_MIN_DIFFICULTY = 0x1f0fffff  # regtest
SMSG_DIFFICULTY_MAX_DELTA = 0xffff
# 17 of the largest steps down from the regtest floor, where compact + 0xffff carries into the exponent byte
CARRY_DIFFICULTY = SMSG_MIN_DIFFICULTY - 17 * SMSG_DIFFICULTY_MAX_DELTA
NUM_MESSAGES = 8


class SmsgDifficultyTest(ParticlTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [['-debug', '-noacceptnonstdtxn', '-reservebalance=10000000', '-smsgscanincoming'] for i in range(self.num_nodes)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.add_nodes(self.num_nodes, extra_args=self.extra_args)
        self.start_nodes()
        self.connect_nodes(0, 1)
        self.sync_all()

    def tip_smsg_difficulty(self, node):
        coinstake = node.getblock(node.getbestblockhash(), 2)['tx'][0]
        return int(coinstake['vout'][0]['smsgdifficulty'], 16)

    def run_test(self):
        nodes = self.nodes

        self.import_genesis_coins_a(nodes[0])
        self.import_genesis_coins_b(nodes[1])

        assert_equal(CARRY_DIFFICULTY, 0x1eff0010)
        # Harder than any vote on the floor's copy of the scale, so the vote moves toward the target's own compact value
        far_target = '%064x' % (0xffff << 200)
        ro = nodes[0].walletsettings('stakingoptions', {'smsgdifficultytarget': far_target})
        assert_equal(ro['warnings'], ["smsgdifficultytarget is harder than any smsgdifficulty vote on the minimum difficulty's scale."])
        self.stakeBlocks(17)
        for node in nodes:
            assert_equal(self.tip_smsg_difficulty(node), CARRY_DIFFICULTY)

        address0 = nodes[0].getnewaddress()
        address1 = nodes[1].getnewaddress()
        nodes[0].smsgaddlocaladdress(address0)
        nodes[1].smsgaddlocaladdress(address1)
        nodes[1].smsgaddaddress(address0, nodes[0].smsggetpubkey(address0)['publickey'])

        self.log.info('Sending %d free messages at difficulty %08x' % (NUM_MESSAGES, CARRY_DIFFICULTY))
        for i in range(NUM_MESSAGES):
            ro = nodes[1].smsgsend(address1, address0, 'Message %d' % i)
            assert_equal(ro['result'], 'Sent.')

        self.waitForSmsgExchange(NUM_MESSAGES, 1, 0)
        assert_equal(len(nodes[0].smsginbox('all')['messages']), NUM_MESSAGES)
        peers = nodes[0].smsgpeers()
        assert_equal(len(peers), 1)
        assert_equal(peers[0]['misbehaving'], 0)

        # The sender hashes to 0x1efe0011, about 30.5 times the work of the regtest floor's 0x1f0f0000
        self.log.info('Free messages needing more than maxSendWork times the floor work are refused before hashing')
        nodes[1].smsgoptions('set', 'maxSendWork', 30)
        assert_equal([o['value'] for o in nodes[1].smsgoptions('list')['options'] if o['name'] == 'maxSendWork'], [30])
        for options in ({}, {'submitmsg': False}):
            ro = nodes[1].smsgsend(address1, address0, 'Refused', False, 1, False, options)
            assert_equal(ro['result'], 'Send failed.')
            assert_equal(ro['error'], 'Difficulty above maxSendWork')
        nodes[1].smsgoptions('set', 'maxSendWork', '31')
        ro = nodes[1].smsgsend(address1, address0, 'Allowed')
        assert_equal(ro['result'], 'Sent.')
        nodes[1].smsgoptions('set', 'maxSendWork', 0)

        self.log.info('The staker walks a vote on another copy of the scale back to the copy holding the floor, within smsgmaxdifficulty times the floor work')
        nodes[0].walletsettings('stakingoptions', {'smsgdifficultytarget': far_target, 'smsgmaxdifficulty': 31})
        for expected in (0x1f00000f, 0x1f01000e, 0x1f02000d, 0x1f02000d):
            self.stakeBlocks(1)
            for node in nodes:
                assert_equal(self.tip_smsg_difficulty(node), expected)

        self.log.info('The staker steps a difficulty past smsgmaxdifficulty times the floor work back toward it')
        nodes[0].walletsettings('stakingoptions', {'smsgdifficultytarget': far_target, 'smsgmaxdifficulty': 0})
        self.stakeBlocks(3)
        for node in nodes:
            assert_equal(self.tip_smsg_difficulty(node), 0x1eff0010)
        nodes[0].walletsettings('stakingoptions', {'smsgdifficultytarget': far_target, 'smsgmaxdifficulty': 31})
        for expected in (0x1f00000f, 0x1f01000e, 0x1f02000d, 0x1f02000d):
            self.stakeBlocks(1)
            for node in nodes:
                assert_equal(self.tip_smsg_difficulty(node), expected)

        self.log.info('The staker steps a vote at home past smsgmaxdifficulty times the floor work back within it')
        nodes[0].walletsettings('stakingoptions', {'smsgdifficultytarget': far_target, 'smsgmaxdifficulty': 0})
        self.stakeBlocks(1)
        for node in nodes:
            assert_equal(self.tip_smsg_difficulty(node), 0x1f01000e)
        nodes[0].walletsettings('stakingoptions', {'smsgdifficultytarget': far_target, 'smsgmaxdifficulty': 31})
        for expected in (0x1f02000d, 0x1f02000d):
            self.stakeBlocks(1)
            for node in nodes:
                assert_equal(self.tip_smsg_difficulty(node), expected)

        self.log.info('The staker votes for the difficulty under which senders hash to smsgdifficultytarget')
        ro = nodes[0].walletsettings('stakingoptions', {'smsgdifficultytarget': '%064x' % (0xffff << 224), 'smsgmaxdifficulty': 0})
        assert ('warnings' not in ro)
        self.stakeBlocks(2)
        for node in nodes:
            assert_equal(self.tip_smsg_difficulty(node), 0x1f01fffe)
            # The compact form of 0xffff << 224
            assert_equal(node.smsggetdifficulty(-1, True), 0x1f00ffff)
            # 0x0f0000 / 0xffff times the work at the floor
            assert (abs(float(node.smsggetdifficulty()) - 15.0002) < 0.0001)

        # Senders hash to the vote minus 0xffff, here 0x1f000000: a zero target that no nonce meets
        self.log.info('Free messages are refused and smsggetdifficulty errors while the send target is zero')
        nodes[0].walletsettings('stakingoptions', {'smsgdifficultytarget': far_target, 'smsgmaxdifficulty': 0})
        self.stakeBlocks(1)
        for node in nodes:
            assert_equal(self.tip_smsg_difficulty(node), 0x1f00ffff)
        for options in ({}, {'submitmsg': False}):
            ro = nodes[1].smsgsend(address1, address0, 'Refused', False, 1, False, options)
            assert_equal(ro['result'], 'Send failed.')
            assert_equal(ro['error'], 'Difficulty target is zero')
        assert_raises_rpc_error(-1, 'Difficulty out of range', nodes[0].smsggetdifficulty)


if __name__ == '__main__':
    SmsgDifficultyTest().main()
