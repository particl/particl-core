#!/usr/bin/env python3
# Copyright (c) 2026 The Particl Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test that received messages are scanned by the scan thread, including those left by a previous run."""

from test_framework.test_particl import ParticlTestFramework
from test_framework.util import assert_equal


class SmsgScanTest(ParticlTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [['-smsgscanincoming', '-smsgsaddnewkeys'] for i in range(self.num_nodes)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.add_nodes(self.num_nodes, extra_args=self.extra_args)
        self.start_nodes([self.extra_args[0] + ['-smsgscanpause'], self.extra_args[1]])
        self.connect_nodes(0, 1)

    def run_test(self):
        nodes = self.nodes

        nodes[0].extkeyimportmaster(nodes[0].mnemonic('new')['master'])
        self.import_genesis_coins_a(nodes[1])

        address0 = nodes[0].getnewaddress()
        address1 = nodes[1].getnewaddress()
        nodes[1].smsgaddaddress(address0, nodes[0].smsglocalkeys()['wallet_keys'][0]['public_key'])

        self.log.info('A received message is stored but left for the scan thread')
        ro = nodes[1].smsgsend(address1, address0, 'Scanned after a restart.')
        assert_equal(ro['result'], 'Sent.')
        self.wait_until(lambda: nodes[0].smsgbuckets()['total']['messages'] == 1)
        assert_equal(nodes[0].smsggetinfo()['pending_scan'], 1)
        assert_equal(len(nodes[0].smsginbox()['messages']), 0)

        self.log.info('A restart scans what the previous run left')
        self.restart_node(0, self.extra_args[0] + ['-wallet=default_wallet'])
        self.connect_nodes(0, 1)
        self.wait_until(lambda: len(nodes[0].smsginbox('all')['messages']) == 1)
        assert_equal(nodes[0].smsginbox('all')['messages'][0]['text'], 'Scanned after a restart.')

        self.log.info('A message received while running reaches the inbox')
        ro = nodes[1].smsgsend(address1, address0, 'Scanned on the next tick.')
        assert_equal(ro['result'], 'Sent.')
        self.waitForSmsgExchange(2, 1, 0)
        texts = [m['text'] for m in nodes[0].smsginbox('all')['messages']]
        assert ('Scanned on the next tick.' in texts)


if __name__ == '__main__':
    SmsgScanTest().main()
